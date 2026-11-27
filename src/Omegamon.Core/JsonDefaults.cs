using System.Text.Json;
using System.Text.Json.Serialization;

namespace Omegamon.Core;

public static class JsonDefaults
{
    public static JsonSerializerOptions Options { get; } = Create(false);
    public static JsonSerializerOptions Indented { get; } = Create(true);

    private static JsonSerializerOptions Create(bool indented)
    {
        var o = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            WriteIndented = indented,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };
        o.Converters.Add(new JsonStringEnumConverter());
        return o;
    }

    public static T? ReadFile<T>(string path) where T : class
    {
        if (!File.Exists(path)) return null;
        try
        {
            return JsonSerializer.Deserialize<T>(File.ReadAllText(path), Options);
        }
        catch (JsonException)
        {
            var backup = path + ".corrupt-" + DateTime.Now.ToString("yyyyMMddHHmmss");
            File.Copy(path, backup, true);
            return null;
        }
    }

    public static void WriteFileAtomic<T>(string path, T value)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(value, Indented));
        File.Move(tmp, path, true);
    }
}
