#!/usr/bin/env node
// dependency-range-audit [--json | --sarif] [--fix] [MANIFEST ...]
import { runCli } from './main.js'

runCli(process.argv.slice(2)).then((code) => { process.exitCode = code }, (error: unknown) => {
  console.error(error)
  process.exitCode = 2
})
