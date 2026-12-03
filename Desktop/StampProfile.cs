using System.Text.Json.Serialization;

namespace SignPdfGost.Desktop;

internal sealed record StampProfile
{
    [JsonPropertyName("organization")]
    public string Organization { get; init; } = "";
    [JsonPropertyName("font_family")]
    public string FontFamily { get; init; } = "Arial";
    [JsonPropertyName("font_size")]
    public int FontSize { get; init; } = 13;
    [JsonPropertyName("background")]
    public string Background { get; init; } = "#EDF3F8";
    [JsonPropertyName("border")]
    public string Border { get; init; } = "#375E82";
    [JsonPropertyName("text")]
    public string TextColor { get; init; } = "#173B60";
    [JsonPropertyName("background_opacity")]
    public int BackgroundOpacity { get; init; } = 100;
    [JsonPropertyName("logo")]
    public string? Logo { get; init; }
}
