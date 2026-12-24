#!/usr/bin/env node
// dependency-range-audit [--json | --sarif] [--fix] [MANIFEST ...]
import { runCli } from './main.js'

// A closed pipe (dependency-range-audit . | head) ends the run quietly.
for (const stream of [process.stdout, process.stderr]) {
  stream.on('error', (error: NodeJS.ErrnoException) => {
    if (error.code === 'EPIPE') process.exit(process.exitCode ?? 0)
    throw error
  })
}

runCli(process.argv.slice(2)).then((code) => { process.exitCode = code }, (error: unknown) => {
  console.error(error)
  process.exitCode = 2
})
