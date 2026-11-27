using System.IO;
using Omegamon.Core;

namespace Omegamon.Digivice.Services;

public sealed class UiPrefs
{
    public const double MinScale = 0.8;
    public const double MaxScale = 1.6;

    private static readonly string FilePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Omegamon", "digivice.json");

    public string Language { get; set; } = "pt-BR";
    public string Theme { get; set; } = "Dark";
    public double Scale { get; set; } = 1.0;
    public string Overlay { get; set; } = "Held";
    public string ConnectionsGroup { get; set; } = "None";
    public string PendingGroup { get; set; } = "None";
    public string CrestsGroup { get; set; } = "Kind";
    public string BlocksGroup { get; set; } = "None";
    public double WindowWidth { get; set; } = 1280;
    public double WindowHeight { get; set; } = 780;

    public static UiPrefs Load()
    {
        try
        {
            var p = JsonDefaults.ReadFile<UiPrefs>(FilePath) ?? new UiPrefs();
            p.Scale = Math.Clamp(p.Scale, MinScale, MaxScale);
            return p;
        }
        catch { return new UiPrefs(); }
    }

    [System.Text.Json.Serialization.JsonIgnore]
    public bool Persist { get; init; } = true;

    public void Save()
    {
        if (!Persist) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            JsonDefaults.WriteFileAtomic(FilePath, this);
        }
        catch { }
    }
}
