#!/usr/bin/env node
/**
 * The executable entry point.
 *
 * Running the CLI lives here rather than in `main.ts` so that importing `main.ts` has no
 * side effect. With the call at module scope, any test that imported it ran the whole
 * tool against the developer's real `$HOME` — so nothing in `main.ts` could be tested,
 * and its SQL had to be reproduced in the test suite to be exercised at all.
 */

import { NodeRuntime } from "@effect/platform-node"
import { Effect } from "effect"
import { appLayer, cli } from "./main.js"

cli(process.argv).pipe(Effect.provide(appLayer), NodeRuntime.runMain)
