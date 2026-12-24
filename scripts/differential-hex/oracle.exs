# Reads [[requirement, [versions...]], ...] as JSON on stdin; prints per case [valid, [match? per version (null if the
# version does not parse)], [compare of consecutive valid versions]] with Elixir's Version (allow_pre: true, as
# Hex 2's resolver matches).
cases = JSON.decode!(IO.read(:stdio, :eof))
out =
  for [req, versions] <- cases do
    parsed = Version.parse_requirement(req)
    results =
      for v <- versions do
        case {Version.parse(v), parsed} do
          {{:ok, _}, {:ok, r}} -> Version.match?(v, r)
          {{:ok, _}, :error} -> "valid"
          {:error, _} -> nil
        end
      end
    valid = for v <- versions, match?({:ok, _}, Version.parse(v)), do: v
    order =
      valid
      |> Enum.chunk_every(2, 1, :discard)
      |> Enum.map(fn [a, b] -> case Version.compare(a, b) do :lt -> -1; :eq -> 0; :gt -> 1 end end)
    [match?({:ok, _}, parsed), results, order]
  end
IO.puts(JSON.encode!(out))
