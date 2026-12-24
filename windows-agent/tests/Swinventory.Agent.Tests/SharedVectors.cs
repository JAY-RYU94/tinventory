using System.Text.Json;

namespace Swinventory.Agent.Tests;

/// <summary>Python 에이전트와 함께 쓰는 수집 규칙의 기준(contracts/*-vectors.json). 한쪽만 규칙을 바꾸면 이 파일을 쓰는 시험이 실패한다.</summary>
internal static class SharedVectors
{
    public static JsonElement Load(string file) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "contracts", file))).RootElement;

    private static IEnumerable<JsonElement> Cases(string file) => Load(file).GetProperty("cases").EnumerateArray();

    /// <summary>시험 하나가 사례 하나를 맡도록 이름만 넘긴다.</summary>
    public static TheoryData<string> Names(string file) => new(Cases(file).Select(c => c.GetProperty("name").GetString()!));

    public static JsonElement Case(string file, string name) => Cases(file).Single(c => c.GetProperty("name").GetString() == name);

    public static string[] Strings(JsonElement list) => list.EnumerateArray().Select(item => item.GetString()!).ToArray();
}
