import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readRequirementsTxt, readPyproject, readPackageJson, readCargoToml, readManifest } from '../dist/index.js'

test('requirements files', () => {
  const { declared, skipped } = readRequirementsTxt([
    '# comment',
    'Django>=3.2,<5  # inline comment',
    'requests[socks] >=2.20 \\',
    '    ; python_version >= "3.8"',
    'numpy==1.26.4 --hash=sha256:abc',
    '-r other.txt',
    '-e .',
    './local/pkg',
    'pkg @ https://example.com/pkg.whl',
    'tool>=${VERSION}',
    'urllib3'
  ].join('\n'), 'requirements.txt')
  assert.deepEqual(declared.map((d) => [d.name, d.range, d.line]), [['Django', '>=3.2,<5', 2], ['requests', '>=2.20', 3], ['numpy', '==1.26.4', 5], ['urllib3', '', 11]])
  assert.equal(declared[0].withRange('>=4.2,<5'), 'Django>=4.2,<5')
  assert.equal(declared[3].withRange('>=2.0'), 'urllib3>=2.0')
  assert.equal(skipped.length, 5)
})

test('pyproject.toml', () => {
  const { declared } = readPyproject(`
[build-system]
requires = ["setuptools>=61"]
[project]
name = "x"
dependencies = ["attrs>=21", "rich ; sys_platform != 'win32'"]
[project.optional-dependencies]
docs = ["sphinx>=7,<8"]
[dependency-groups]
test = ["pytest>=8", {include-group = "docs"}]
`, 'pyproject.toml')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range, d.line]), [
    ['project.dependencies', 'attrs', '>=21', 6],
    ['project.dependencies', 'rich', '', 6],
    ['project.optional-dependencies.docs', 'sphinx', '>=7,<8', 8],
    ['dependency-groups.test', 'pytest', '>=8', 10],
    ['build-system.requires', 'setuptools', '>=61', 3]
  ])
  assert.equal(declared[1].withRange('>=13'), "rich>=13 ; sys_platform != 'win32'")
})

test('package.json', () => {
  const { declared, skipped } = readPackageJson(JSON.stringify({
    dependencies: { lodash: '^4.17.0', ws: 'npm:ws@^7.0.0', local: 'file:../x', tag: 'latest', gh: 'github:a/b' },
    devDependencies: { '@scope/p': '~1.2' }
  }, null, 2), 'package.json')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range]), [['dependencies', 'lodash', '^4.17.0'], ['dependencies', 'ws', '^7.0.0'], ['devDependencies', '@scope/p', '~1.2']])
  assert.equal(declared[1].withRange('^7.5.10'), '"ws": "npm:ws@^7.5.10"')
  assert.equal(skipped.length, 3)
  assert.throws(() => readManifest('', 'build.gradle'))
})

test('review 1, F3 and F6: comment lines end continuations; attached option values', () => {
  const { declared, skipped } = readRequirementsTxt('# pinned below \\\nrequests>=2.0\nflask>=1 \\\n  # note\nrich\n-rother.txt\n-cc.txt\n-eflask\npkg>=1,\n', 'requirements.txt')
  assert.deepEqual(declared.map((d) => [d.name, d.range]), [['requests', '>=2.0'], ['flask', '>=1'], ['rich', ''], ['pkg', '>=1,']])
  assert.equal(skipped.length, 3)
})

test('review 1, F9: package.json lines are found in their own section', () => {
  const { declared } = readPackageJson('{\n  "name": "react",\n  "dependencies": {\n    "react": "^1.0.0"\n  }\n}\n', 'package.json')
  assert.equal(declared[0].line, 4)
})

test('Cargo.toml', () => {
  const { declared, skipped } = readCargoToml(`
[package]
name = "x"
[dependencies]
serde = "1.0"
hyper = { version = "0.14", features = ["full"] }
renamed = { package = "real-crate", version = "^2" }
local = { path = "../local" }
both = { path = "../both", version = "0.3" }
shared = { workspace = true }
other = { version = "1", registry = "private" }
[dev-dependencies]
tokio = "1"
[target.'cfg(unix)'.dependencies]
nix = ">=0.20, <0.30"
[workspace.dependencies]
anyhow = "1.0.70"
`, 'Cargo.toml')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range]), [
    ['dependencies', 'serde', '1.0'], ['dependencies', 'hyper', '0.14'], ['dependencies', 'real-crate', '^2'], ['dependencies', 'both', '0.3'],
    ['dev-dependencies', 'tokio', '1'], ['target.cfg(unix).dependencies', 'nix', '>=0.20, <0.30'], ['workspace.dependencies', 'anyhow', '1.0.70']
  ])
  assert.deepEqual(skipped.map((s) => s.reason), ['a git or path dependency without a version', 'inherited from the workspace (audit the workspace manifest)', 'not from crates.io'])
})

test('review 2: Cargo display forms, legacy section names, path notes and line numbers', () => {
  const content = '[package]\nname = "x"\nversion = "1.0.0"\n[features]\nserde1 = []\n[dependencies]\nserde1 = { package = "serde", version = ">=1", features = ["derive"] }\ninternal = { path = "../i", version = "0.1" }\n[dependencies.tokio]\nversion = "1"\n[dev_dependencies]\ncc = ">=1"\n'
  const { declared } = readCargoToml(content, 'Cargo.toml')
  assert.deepEqual(declared.map((d) => [d.section, d.text, d.line]), [
    ['dependencies', 'serde1 = { package = "serde", version = ">=1", ... }', 7],
    ['dependencies', 'internal = { version = "0.1", ... }', 8],
    ['dependencies', 'tokio = { version = "1" }', 9],
    ['dev_dependencies', 'cc = ">=1"', 12]
  ])
  assert.equal(declared[0].name, 'serde')
  assert.equal(declared[0].withRange('>=2'), 'serde1 = { package = "serde", version = ">=2", ... }')
  assert.match(declared[1].note, /path or git/)
})

test('review 2, L11: the requirement keeps its spacing before options', () => {
  const { declared } = readRequirementsTxt('pkg  >=1.0 --hash=sha256:abc\n', 'requirements.txt')
  assert.equal(declared[0].text, 'pkg  >=1.0')
})

test('composer.json and Packagist metadata', async () => {
  const { readComposerJson, packagistVersions } = await import('../dist/index.js')
  const { declared, skipped } = readComposerJson(JSON.stringify({ require: { php: '>=8.1', 'ext-json': '*', 'Vendor/Pkg': '^1.2', 'a/b': 'dev-main' }, 'require-dev': { 'c/d': '~2.0' } }, null, 2), 'composer.json')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range]), [['require', 'vendor/pkg', '^1.2'], ['require-dev', 'c/d', '~2.0']])
  assert.equal(skipped.length, 3)
  const minified = { minified: 'composer/2.0', packages: { 'v/p': [{ name: 'v/p', version: '2.0.0', require: { php: '>=8' } }, { version: '1.0.0', require: '__unset' }] } }
  assert.deepEqual(packagistVersions(minified, 'v/p').map((v) => v.version), ['2.0.0', '1.0.0'])
})

test('Gemfile and gemspec', async () => {
  const { readGemfile } = await import('../dist/index.js')
  const gemfile = readGemfile([
    'source "https://rubygems.org"',
    'gem "rails", "~> 7.0", ">= 7.0.4" # web',
    "gem 'rack', ['>= 2', '< 4'], require: false",
    'gem "devise"',
    'gem "mine", path: "../mine"',
    'gem "dyn", VERSION',
    'gem "x", "#{v}"',
    '  gem "puma", ">= 4.3"'
  ].join('\n'), 'Gemfile')
  assert.deepEqual(gemfile.declared.map((d) => [d.name, d.range, d.line]), [['rails', '~> 7.0, >= 7.0.4', 2], ['rack', '>= 2, < 4', 3], ['devise', '', 4], ['puma', '>= 4.3', 8]])
  assert.equal(gemfile.declared[0].withRange('~> 7.0, >= 7.1.5'), 'gem "rails", "~> 7.0", ">= 7.1.5"')
  assert.equal(gemfile.declared[1].withRange('>= 3'), "gem 'rack', '>= 3', require: false")
  assert.deepEqual(gemfile.skipped.map((s) => s.reason), ['not from rubygems.org (path, git or source option)', 'a requirement is not a plain string literal', 'a requirement is not a plain string literal'])
  const spec = readGemfile('Gem::Specification.new do |spec|\n  spec.add_dependency "a", "~> 1.0"\n  spec.add_development_dependency("b", ">= 2")\nend\n', 'x.gemspec')
  assert.deepEqual(spec.declared.map((d) => [d.section, d.name, d.range]), [['add_dependency', 'a', '~> 1.0'], ['add_development_dependency', 'b', '>= 2']])
})

test('review 4: gemspec block variable `gem`, source blocks, options, comments, continuations, several statements', async () => {
  const { readGemfile } = await import('../dist/index.js')
  const spec = readGemfile('Gem::Specification.new do |gem|\n  gem.add_dependency "a", "~> 1.0"\n  gem.add_development_dependency "b"\nend\n', 'x.gemspec')
  assert.deepEqual(spec.declared.map((d) => d.name), ['a', 'b'])
  const g = readGemfile([
    'git_source(:corp) { |r| "https://git.example.com/#{r}" }',
    'source "https://gems.example.com" do',
    '  gem "private-a"',
    'end',
    'group :dev do',
    '  gem "rspec", "~> 3.0"',
    'end',
    'gem "c", gist: "123"',
    'gem "d", :gitlab => "x/d"',
    'gem "e", corp: "x/e"',
    'gem "f", require: "git: no"',
    'gem "g", ">= 1, < 2"',
    'gem "h", ">= 1.0" "< 1.5"',
    'gem("i", ">= 1",',
    '    "< 2")',
    '=begin',
    'gem "j"',
    '=end',
    'x = <<~TXT',
    '  gem "k"',
    'TXT',
    'gem "l"; gem "m"',
    '__END__',
    'gem "n"'
  ].join('\n'), 'Gemfile')
  assert.deepEqual(g.declared.map((d) => d.name), ['rspec', 'f'])
  assert.deepEqual(g.skipped.map((s) => s.text.slice(0, 18)), ['gem "private-a"', 'gem "c", gist: "12', 'gem "d", :gitlab =', 'gem "e", corp: "x/', 'gem "g", ">= 1, < ', 'gem "h", ">= 1.0" ', 'gem("i", ">= 1",', 'gem "l"; gem "m"'])
})

test('review 3, L7: a Packagist response without the package gives no versions', async () => {
  const { packagistVersions } = await import('../dist/index.js')
  assert.deepEqual(packagistVersions({ packages: { 'other/pkg': [{ version: '1.0.0' }] } }, 'v/p'), [])
})

test('MSBuild project files', async () => {
  const { readMsbuild } = await import('../dist/index.js')
  const { declared, skipped } = readMsbuild([
    '<Project>',
    '  <ItemGroup>',
    '    <!-- <PackageReference Include="Old" Version="1.0" /> -->',
    "    <PackageReference Include='A.B' Version='[1.0, 2.0)' />",
    '    <PackageReference Include="C"><Version>3.0.0</Version></PackageReference>',
    '    <PackageReference Include="D" Version="$(DVersion)" />',
    '    <PackageVersion Include="E" Version="4.1.0" />',
    '    <PackageReference Include="F" />',
    '  </ItemGroup>',
    '</Project>'
  ].join('\n'), 'Directory.Packages.props')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range, d.line]), [['PackageReference', 'A.B', '[1.0, 2.0)', 4], ['PackageReference', 'C', '3.0.0', 5], ['PackageVersion', 'E', '4.1.0', 7]])
  assert.deepEqual(skipped.map((s) => s.reason), ['an MSBuild property', 'no version (central package management or a property elsewhere)'])
})

test('review 5: ">" in attributes, case-insensitive attributes, VersionOverride first, expressions as names', async () => {
  const { readMsbuild } = await import('../dist/index.js')
  const { declared, skipped } = readMsbuild([
    '<ItemGroup>',
    '  <PackageReference Include="A" Condition="\'$(Major)\' > \'5\'" Version="1.0.0" />',
    '  <PackageReference Include="B" version="2.0.0" />',
    '  <PackageReference Include="C"><Version>3.0.0</Version><VersionOverride>3.1.0</VersionOverride></PackageReference>',
    '  <PackageReference Include="$(Pkg)" Version="1.0.0" />',
    '  <GlobalPackageReference Include="D" Version="4.0.0" />',
    '</ItemGroup>'
  ].join('\n'), 'x.csproj')
  assert.deepEqual(declared.map((d) => [d.name, d.range]), [['A', '1.0.0'], ['B', '2.0.0'], ['C', '3.1.0'], ['D', '4.0.0']])
  assert.equal(skipped.length, 1)
})

test('Pipfile', async () => {
  const { readPipfile } = await import('../dist/index.js')
  const { declared, skipped } = readPipfile([
    '[[source]]', 'url = "https://pypi.org/simple"', 'name = "pypi"',
    '[packages]', 'requests = ">=2.20"', 'flask = "*"', 'django = {version = "~=4.2", extras = ["bcrypt"]}', 'mine = {path = "."}',
    '[dev-packages]', 'pytest = "==7.0.0"',
    '[requires]', 'python_version = "3.12"'
  ].join('\n'), 'Pipfile')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range, d.line]), [['packages', 'requests', '>=2.20', 5], ['packages', 'flask', '', 6], ['packages', 'django', '~=4.2', 7], ['dev-packages', 'pytest', '==7.0.0', 10]])
  assert.equal(declared[1].withRange('>=3.0'), 'flask = ">=3.0"')
  assert.equal(declared[2].withRange('~=4.2,>=4.2.20'), 'django = { version = "~=4.2,>=4.2.20", ... }')
  assert.equal(skipped.length, 1)
})

test('pyproject.toml: Poetry dependencies and groups', async () => {
  const { declared, skipped } = readPyproject([
    '[tool.poetry.dependencies]', 'python = "^3.10"', 'requests = "^2.20"', 'django = { version = ">=3.2,<5", extras = ["argon2"] }',
    'mine = { path = "../mine" }', 'multi = [{ version = "1", python = "<3.8" }, { version = "2", python = ">=3.8" }]',
    '[tool.poetry.group.dev.dependencies]', 'pytest = "^7.0 || ^8.0"'
  ].join('\n'), 'pyproject.toml')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range, d.flavor, d.line]), [
    ['tool.poetry.dependencies', 'requests', '^2.20', 'poetry', 3],
    ['tool.poetry.dependencies', 'django', '>=3.2,<5', 'poetry', 4],
    ['tool.poetry.group.dev.dependencies', 'pytest', '^7.0 || ^8.0', 'poetry', 8]
  ])
  assert.equal(skipped.length, 2)
})

test('review 6: Poetry 2 with [project], version-less tables, source, allow-prereleases; Pipfile VCS, index, bare versions, allow_prereleases', async () => {
  const { readPipfile } = await import('../dist/index.js')
  const p = readPyproject([
    '[project]', 'name = "x"', 'dependencies = ["foo>=0.5"]',
    '[tool.poetry.dependencies]', 'foo = { version = ">=1.0", allow-prereleases = true }',
    '[tool.poetry.group.dev.dependencies]', 'bar = { extras = ["socks"] }', 'baz = { version = "^1.0", source = "private" }', 'qux = { version = "^2.0", allow-prereleases = true }'
  ].join('\n'), 'pyproject.toml')
  assert.deepEqual(p.declared.map((d) => [d.section, d.name, d.range, d.context, d.line]), [
    ['project.dependencies', 'foo', '>=0.5', undefined, 3],
    ['tool.poetry.group.dev.dependencies', 'bar', '*', undefined, 7],
    ['tool.poetry.group.dev.dependencies', 'qux', '^2.0', { allowPrereleases: true }, 9]
  ])
  assert.deepEqual(p.skipped.map((s) => s.reason), ['Poetry 2 reads [project] dependencies; this entry only adds settings to them', 'from another package source'])
  const f = readPipfile('[pipenv]\nallow_prereleases = true\n[packages]\na = "1.0"\nb = {hg = "https://x"}\nc = {version = "*", index = "private"}\nd = ">=2"\n', 'Pipfile')
  assert.deepEqual(f.declared.map((d) => [d.name, d.range, d.context]), [['a', '==1.0', { allowPrereleases: true }], ['d', '>=2', { allowPrereleases: true }]])
  assert.equal(f.skipped.length, 2)
  assert.equal(readManifest('pkg>=1\n', 'REQUIREMENTS.TXT').declared.length, 1)
})

test('pyproject.toml: the project\'s Python versions go with its declarations', () => {
  const pep621 = readPyproject('[project]\nrequires-python = ">=3.9"\ndependencies = ["a>=1"]\n', 'pyproject.toml')
  assert.deepEqual(pep621.declared[0].context, { projectPlatform: '>=3.9' })
  const poetryFile = readPyproject('[tool.poetry.dependencies]\npython = "^3.10"\nb = { version = "^1.0", allow-prereleases = true }\n', 'pyproject.toml')
  assert.deepEqual(poetryFile.declared[0].context, { allowPrereleases: true, projectPlatform: '>=3.10,<4' })
})

test('the project\'s platform: engines.node, rust-version, require.php', async () => {
  const { readComposerJson } = await import('../dist/index.js')
  assert.deepEqual(readPackageJson('{"engines": {"node": ">=18"}, "dependencies": {"a": "^1.0.0"}}', 'package.json').declared[0].context, { projectPlatform: '>=18' })
  assert.deepEqual(readCargoToml('[package]\nname = "x"\nrust-version = "1.70"\n[dependencies]\na = "1"\n', 'Cargo.toml').declared[0].context, { projectPlatform: '1.70' })
  assert.deepEqual(readCargoToml('[workspace.package]\nrust-version = "1.72"\n[workspace.dependencies]\na = "1"\n', 'Cargo.toml').declared[0].context, { projectPlatform: '1.72' })
  assert.deepEqual(readComposerJson('{"require": {"php": ">=8.1", "a/b": "^1.0"}}', 'composer.json').declared[0].context, { projectPlatform: '>=8.1' })
})

test('review 8: markers, Poetry python keys, Cargo workspace rust-version, Pipfile python_version', async () => {
  const { readPipfile } = await import('../dist/index.js')
  const p = readPyproject('[project]\nrequires-python = ">=3.9"\ndependencies = ["a>=1", "b>=1; python_version >= \'3.13\'"]\n', 'pyproject.toml')
  assert.deepEqual(p.declared.map((d) => d.context), [{ projectPlatform: '>=3.9' }, undefined])
  const c = readCargoToml('[package]\nname = "x"\nrust-version.workspace = true\n[workspace.package]\nrust-version = "1.70"\n[dependencies]\na = "1"\n', 'Cargo.toml')
  assert.deepEqual(c.declared[0].context, { projectPlatform: '1.70' })
  const f = readPipfile('[packages]\na = ">=1"\n[requires]\npython_version = "3.11"\n', 'Pipfile')
  assert.deepEqual(f.declared[0].context, { projectPlatform: '==3.11.*' })
})

test('go.mod', async () => {
  const { readGoMod } = await import('../dist/index.js')
  const { declared, skipped } = readGoMod([
    'module example.com/x', '', 'go 1.21', '',
    'require github.com/a/b v1.2.3',
    'require (', '\tgolang.org/x/net v0.10.0', '\tgolang.org/x/crypto v0.1.0 // indirect', '\texample.com/local v1.0.0', '\texample.com/pinned v1.1.0', ')',
    'replace example.com/local => ../local',
    'replace example.com/pinned v1.0.0 => example.com/fork v1.0.0'
  ].join('\n'), 'go.mod')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range, d.line]), [
    ['require', 'github.com/a/b', 'v1.2.3', 5], ['require', 'golang.org/x/net', 'v0.10.0', 7],
    ['require (indirect)', 'golang.org/x/crypto', 'v0.1.0', 8], ['require', 'example.com/pinned', 'v1.1.0', 10]
  ])
  assert.deepEqual(skipped.map((s) => s.reason), ['replaced by a replace directive'])
})

test('review 10: go.mod excludes, shorthand versions, module path checks, the indirect rule', async () => {
  const { readGoMod } = await import('../dist/index.js')
  const { declared, skipped } = readGoMod('module x\nrequire (\n\ta.example/m v1.2\n\tb.example/../x v1.0.0\n\tc.example/n v1.0.0 // indirect; needed by d\n\td.example/o v1.0.0 // not indirect\n)\nexclude a.example/m v1.3.0\n', 'go.mod')
  assert.deepEqual(declared.map((d) => [d.name, d.range, d.section, d.context]), [
    ['a.example/m', 'v1.2.0', 'require', { excluded: ['v1.3.0'] }], ['c.example/n', 'v1.0.0', 'require (indirect)', undefined], ['d.example/o', 'v1.0.0', 'require', undefined]
  ])
  assert.deepEqual(skipped.map((s) => s.reason), ['not a module path'])
})

test('mix.exs', async () => {
  const { readMixExs } = await import('../dist/index.js')
  const { declared, skipped } = readMixExs([
    'defp deps do', '  [', '    {:plug, "~> 1.14"},', '    {:earmark, "~> 1.4", only: :dev}, {:jason, ">= 1.0.0"}',
    '    {:my_dep, "~> 2.0", hex: :real_name},', '    {:local, path: "../local"},', '    {:private, "~> 1.0", organization: "acme"},',
    '    # {:commented, "~> 1.0"}', '  ]', 'end'
  ].join('\n'), 'mix.exs')
  assert.deepEqual(declared.map((d) => [d.section, d.name, d.range, d.line]), [
    ['deps', 'plug', '~> 1.14', 3], ['deps (only dev)', 'earmark', '~> 1.4', 4], ['deps', 'jason', '>= 1.0.0', 4], ['deps', 'real_name', '~> 2.0', 5]
  ])
  assert.equal(declared[1].withRange('~> 1.4 and >= 1.4.1'), '{:earmark, "~> 1.4 and >= 1.4.1", only: :dev}')
  assert.equal(skipped.length, 2)
})

test('review 11: mix.exs multi-line tuples, heredocs, attributes, repo: "hexpm", hex: "name"', async () => {
  const { readMixExs } = await import('../dist/index.js')
  const { declared, skipped } = readMixExs([
    '@moduledoc """', '  {:not_a_dep, "~> 1.0"}', '"""',
    'defp deps do', '  [',
    '    {:phoenix,', '     "~> 1.6.0",', '     override: true},',
    '    {:a, @a_version},',
    '    {:b, "~> 1.0", repo: "hexpm"},',
    '    {:c, "~> 2.0", hex: "real_c"}',
    '  ]', 'end'
  ].join('\n'), 'mix.exs')
  assert.deepEqual(declared.map((d) => [d.name, d.range, d.line, d.note]), [
    ['phoenix', '~> 1.6.0', 6, undefined], ['b', '~> 1.0', 10, undefined], ['real_c', '~> 2.0', 11, undefined]
  ])
  assert.deepEqual(skipped.map((s) => s.reason), ['the requirement is not a plain string (a module attribute, interpolation or sigil)'])
})

test('review 12: mix.exs tuples after a multi-line one, # in strings, only: [:dev, :prod], !=', async () => {
  const { readMixExs } = await import('../dist/index.js')
  const { declared, skipped } = readMixExs([
    '[', '  {:a,', '   "~> 1.0"}, {:b, "~> 2.0"},', '  {:c, "~> 1.0", only: [:dev, :prod]}, {:d, "~> 1.0", app: "x#y"}, {:e, "~> 1.0"},', '  {:f, "!= 1.0.0"}', ']'
  ].join('\n'), 'mix.exs')
  assert.deepEqual(declared.map((d) => [d.name, d.section, d.line]), [['a', 'deps', 2], ['b', 'deps', 3], ['c', 'deps', 4], ['d', 'deps', 4], ['e', 'deps', 4]])
  assert.deepEqual(skipped.map((s) => s.reason), ['Hex does not accept != requirements'])
})
