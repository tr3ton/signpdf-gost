# Third-party software

- The Windows packages contain the .NET runtime and Windows Desktop Runtime from Microsoft. License and notices are included alongside the .NET files when supplied by the runtime. [Microsoft .NET distribution terms](https://github.com/dotnet/core/blob/main/license-information.md)
- CPython is distributed under the PSF license. The embeddable distribution includes its license in the python directory. [Python 3.13.17 release](https://www.python.org/downloads/release/python-31317/)
- Python wheels are listed with hashes in windows-python.lock. The packaged python/vendor directory retains package metadata and distributed license files. [PyPI](https://pypi.org/)
- WiX Toolset is used to create the MSI. It is a build tool, installed separately from SignPDF ГОСТ. [WiX package](https://www.nuget.org/packages/wix/5.0.2)
- Windows.Data.Pdf and Windows CryptoAPI are provided by Windows. The separately installed CryptoPro CSP and its licensing remain the responsibility of the installer/operator. [CryptoPro CSP license](https://cryptopro.ru/download?pid=1417)
