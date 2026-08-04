/**
 * The text a redaction leaves behind.
 *
 * Everything downstream rests on this one function. A restore finds a row's site by
 * searching the file for its exact placeholder, the audit database's `context` column is
 * only free of secret material because the marker is a function of the rule and the token
 * and of nothing else, and two secrets of one rule in one file are only separable because
 * their placeholders differ. So both halves are pinned here: the exact bytes written, and
 * injectivity in the pair that produces them.
 */

import { expect, it } from "@effect/vitest"
import { Schema } from "effect"
import { mintToken, redactionPlaceholder } from "../src/domain/findings.js"

/** The shape `mintToken` produces: 128 bits, hex encoded. */
const TOKEN_SHAPE = /^[0-9a-f]{32}$/

it.prop(
  "writes [REDACTED:rule#token], one text per rule and token pair and no other",
  { other: Schema.String, rule: Schema.String },
  ({ other, rule }) => {
    const token = mintToken()
    const elsewhere = mintToken()
    expect(token).toMatch(TOKEN_SHAPE)
    expect(elsewhere).toMatch(TOKEN_SHAPE)

    // The exact text, not merely a text containing both parts: the file on disk and the
    // `context` column both carry it verbatim, so its shape is the contract.
    const placeholder = redactionPlaceholder(rule, token)
    expect(placeholder).toEqual(`[REDACTED:${rule}#${token}]`)

    // Determined by the pair, and injective in each half of it. Were it a function of
    // the rule alone, every site of one rule would read identically and a restore could
    // not tell which plaintext belonged where.
    expect(placeholder).toEqual(redactionPlaceholder(rule, token))
    expect(placeholder === redactionPlaceholder(other, token)).toBe(rule === other)
    expect(token).not.toEqual(elsewhere)
    expect(placeholder).not.toEqual(redactionPlaceholder(rule, elsewhere))
  }
)
