"""Regression cases for manifest review, independent failures and cancellation."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import tempfile
from subprocess import CompletedProcess
from unittest.mock import patch

from pyhanko.pdf_utils.reader import PdfFileReader

from pdf_batch import plan_batch, run_batch
from pdf_workbench import inspect_signatures, sign_pdf
from stage2_selftest import fixture


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--assembly", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as runtime:
        folder = Path(runtime)
        source = folder / "source"
        other = folder / "other"
        destination = folder / "output"
        nested = source / "nested"
        nested.mkdir(parents=True)
        other.mkdir()
        pdf = fixture(True)
        (source / "01-first.pdf").write_bytes(pdf)
        (source / "02-broken.pdf").write_bytes(b"not a pdf")
        (source / "03-changed.pdf").write_bytes(pdf)
        (source / "04-collides.pdf").write_bytes(pdf)
        (nested / "05-after-fault.pdf").write_bytes(pdf)
        (other / "04-collides.pdf").write_bytes(pdf)
        (other / "06-unselected.pdf").write_bytes(pdf)
        destination.mkdir()
        existing = destination / "01-first-test-signed.pdf"
        existing.write_bytes(b"existing file")

        plan = plan_batch([source, source / "04-collides.pdf", other], destination,
                          viewport_box=(0.12, 0.4, 0.7, 0.2))
        assert len(plan["documents"]) == 7
        planned = {Path(row["input"]).name: row for row in plan["documents"]}
        assert planned["01-first.pdf"]["selected"] is False
        assert planned["04-collides.pdf"]["issue"] == "output_exists_or_collides"
        planned["06-unselected.pdf"]["selected"] = False
        planned["05-after-fault.pdf"]["settings"] = {"page": 2, "stamp": {"organization": "Тест"}}
        (source / "03-changed.pdf").write_bytes(pdf + b"\n")

        report = folder / "results.json"
        result = run_batch(plan, report, args.dotnet, args.assembly)
        assert json.loads(report.read_bytes()) == result
        assert result["state"] == "completed"
        status = [item["status"] for item in result["documents"]]
        assert status == ["skipped", "failed", "failed", "signed", "signed", "skipped", "skipped"], status
        assert existing.read_bytes() == b"existing file"
        assert hashlib.sha256((source / "04-collides.pdf").read_bytes()).digest() == hashlib.sha256(pdf).digest()
        tested = destination / "nested" / "05-after-fault-test-signed.pdf"
        result_pdf = tested.read_bytes()
        assert result_pdf.startswith(pdf)
        reader = PdfFileReader(io.BytesIO(result_pdf))
        assert inspect_signatures(reader)[0]["cryptographically_valid"]
        second_page, _ = reader.find_page_for_modification(1)
        assert reader.embedded_signatures[0].sig_field["/P"].container_ref == second_page.reference

        cancel_plan = plan_batch([source], folder / "cancelled", recursive=False)
        signal = folder / "stop"
        signal.touch()
        cancelled = run_batch(cancel_plan, folder / "cancel.json", args.dotnet, args.assembly, cancel_file=signal)
        assert cancelled["state"] == "cancelled"
        assert all(row["status"] == "cancelled" for row in cancelled["documents"])
        assert not (folder / "cancelled").exists()

        provider_inputs = folder / "provider-inputs"
        provider_inputs.mkdir()
        for name in ("a.pdf", "b.pdf", "c.pdf"):
            (provider_inputs / name).write_bytes(pdf)
        def sign_with_provider_response(*values, **options):
            if values[1].name.startswith("a-"):
                return sign_pdf(*values, **(options | {"gost_thumbprint": None}))
            with patch("pdf_workbench.describe_test_certificate", return_value=None), patch(
                "pdf_workbench.subprocess.run", return_value=CompletedProcess([], exit_code, stderr=message)
            ) as backend:
                try:
                    return sign_pdf(*values, **options)
                finally:
                    backend.assert_called_once()
        for exit_code, message, state, status in (
            (3, "Cancelled (0x8010006E).", "cancelled", "interrupted"),
            (4, "PIN rejected (0x8010006B).", "authentication_failed", "failed"),
        ):
            provider_output = folder / f"provider-output-{exit_code}"
            provider_plan = plan_batch([provider_inputs], provider_output)
            provider_report = folder / f"provider-result-{exit_code}.json"
            with patch("pdf_batch.sign_pdf", side_effect=sign_with_provider_response) as batch_sign:
                stopped = run_batch(provider_plan, provider_report, args.dotnet, args.assembly,
                                    gost_thumbprint="a" * 40)
            assert batch_sign.call_count == 2
            assert stopped["state"] == state and json.loads(provider_report.read_bytes()) == stopped
            assert [row["status"] for row in stopped["documents"]] == ["signed", status, "cancelled"]
            assert stopped["documents"][1]["reason"] == message
            assert [path.name for path in provider_output.glob("*.pdf")] == ["a-test-signed.pdf"]
    print("PASS: review selection, collisions, changed inputs, nested folders, independent failures, cancellation.")


if __name__ == "__main__":
    main()
