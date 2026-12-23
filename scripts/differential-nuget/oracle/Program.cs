// Reads [[range, [versions...]], ...] as JSON on stdin; prints per case: whether the range parses (VersionRange.TryParse),
// its normalized string, and per version: null (not a NuGet version) or Satisfies; plus FindBestMatch over the valid ones.
using System.Text.Json;
using NuGet.Versioning;

var cases = JsonSerializer.Deserialize<List<List<JsonElement>>>(Console.In.ReadToEnd())!;
var output = new List<object?>();
foreach (var c in cases)
{
    var text = c[0].GetString()!;
    var versions = c[1].EnumerateArray().Select(v => v.GetString()!).ToList();
    var ok = VersionRange.TryParse(text, out var range);
    var results = versions.Select(v => NuGetVersion.TryParse(v, out var nv) ? (object?)(ok ? range!.Satisfies(nv) : "valid") : null).ToList();
    var valid = versions.Where(v => NuGetVersion.TryParse(v, out _)).Select(NuGetVersion.Parse).ToList();
    var best = ok ? range!.FindBestMatch(valid)?.ToNormalizedString() : null;
    var order = valid.Zip(valid.Skip(1), (a, b) => a.CompareTo(b)).Select(x => Math.Sign(x)).ToList();
    output.Add(new object?[] { ok, ok ? range!.ToNormalizedString() : null, results, best, order });
}
Console.WriteLine(JsonSerializer.Serialize(output));
