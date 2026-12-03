using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SignPdfGost.Desktop;

internal sealed class StampProfileLibrary(string directory)
{
    internal static StampProfileLibrary ForCurrentUser() => new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SignPdfGost", "StampProfiles"));

    internal StampProfile[] ReadAll()
    {
        if (!Directory.Exists(directory))
            return [];

        var profiles = new List<StampProfile>();
        foreach (string path in Directory.EnumerateFiles(directory, "*.json"))
        {
            try
            {
                var profile = Read(path);
                if (!string.IsNullOrWhiteSpace(profile.Organization))
                    profiles.Add(profile);
            }
            catch (Exception error) when (error is JsonException or InvalidDataException or FileNotFoundException)
            {
                // A damaged or removed entry must not hide valid profiles.
            }
        }
        return profiles.OrderBy(profile => profile.Organization, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    internal static StampProfile Read(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 4 * 1024 * 1024)
            throw new InvalidDataException("Размер шаблона превышает 4 МБ.");
        return JsonSerializer.Deserialize<StampProfile>(file)
            ?? throw new InvalidDataException("Шаблон пуст.");
    }

    internal bool Contains(string organization) => File.Exists(PathFor(organization));

    internal void Save(StampProfile profile, bool overwrite)
    {
        string destination = PathFor(profile.Organization);
        Directory.CreateDirectory(directory);
        string temporary = Path.Combine(directory, $"{Guid.NewGuid():N}.tmp");
        try
        {
            using (var file = File.Open(temporary, FileMode.CreateNew))
                JsonSerializer.Serialize(file, profile);
            File.Move(temporary, destination, overwrite);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private string PathFor(string organization)
    {
        string key = organization.Trim().Normalize().ToUpperInvariant();
        if (key.Length == 0)
            throw new InvalidDataException("Укажите организацию для сохранения профиля.");
        return Path.Combine(directory, $"{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)))}.json");
    }
}
