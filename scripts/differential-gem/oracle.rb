# Reads [[requirements, versions], ...] as JSON on stdin; prints per case whether the requirement parses, whether it
# is a pre-release requirement, and per version: null (invalid version) or satisfied_by?. Also the order of
# consecutive valid versions. RubyGems as installed with this Ruby.
require "json"
cases = JSON.parse($stdin.read)
out = cases.map do |reqs, versions|
  begin
    r = Gem::Requirement.new(*reqs)
    valid = true
  rescue StandardError
    valid = false
  end
  results = versions.map do |v|
    next nil unless Gem::Version.correct?(v)
    valid ? r.satisfied_by?(Gem::Version.new(v)) : "valid"
  end
  ok = versions.select { |v| Gem::Version.correct?(v) }
  order = ok.each_cons(2).map { |a, b| Gem::Version.new(a) <=> Gem::Version.new(b) }
  [valid, valid ? r.prerelease? : nil, results, order]
end
puts JSON.generate(out)
