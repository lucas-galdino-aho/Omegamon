namespace Omegamon.Core;

public enum AiProvider { Anthropic, OpenAiCompatible }

public enum AiVerdict { Investigate, Allow, Block }

public static class AiDefaults
{
    public const string AnthropicModel = "claude-opus-5-5";
    public const string OpenAiModel = "gpt-4o-mini";
    public const string OpenAiBaseUrl = "https://api.openai.com/v1";
}

public sealed class AiAnalyzeRequest
{
    public string Key { get; set; } = "";
    public string? PendingKey { get; set; }
    public ConnectionEvent? Event { get; set; }
    public string? Language { get; set; }
}

public sealed class AiAdvice
{
    public string Key { get; set; } = "";
    public bool Running { get; set; }
    public AiVerdict Verdict { get; set; }
    public string Confidence { get; set; } = "";
    public string Summary { get; set; } = "";
    public List<string> Reasons { get; set; } = [];
    public string? Check { get; set; }
    public string? Model { get; set; }
    public AiProvider Provider { get; set; }
    public bool Auto { get; set; }
    public DateTime At { get; set; } = DateTime.Now;
    public string? Error { get; set; }
    public string? SentJson { get; set; }
}
