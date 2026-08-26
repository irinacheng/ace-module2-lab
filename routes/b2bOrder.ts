/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeCode (code: string): boolean {
  if (code.includes('[') || code.includes(']') || code.includes('`')) {
    return false
  }

  // Remove whitespace
  let decoded = code.replace(/\s+/g, '')

  // Remove comments
  decoded = decoded.replace(/\/\/.*/g, '')
  decoded = decoded.replace(/\/\*[\s\S]*?\*\//g, '')

  // Collapse multiple backslashes
  decoded = decoded.replace(/\\+/g, '\\')

  try {
    // Replace \uXXXX
    decoded = decoded.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    // Replace \u{X...}
    decoded = decoded.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    // Replace \xXX
    decoded = decoded.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    // Replace octal escapes
    decoded = decoded.replace(/\\([0-7]{1,3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)))
  } catch (e) {
    return false
  }

  // After decoding, check for any remaining backslashes
  if (decoded.includes('\\')) {
    return false
  }

  // Check function keyword casing: all occurrences of function (case-insensitive) must be exactly lowercase "function"
  const functionMatches = decoded.match(/[fF][uU][nN][cC][tT][iI][oO][nN]/g)
  if (functionMatches !== null) {
    for (const m of functionMatches) {
      if (m !== 'function') {
        return false
      }
    }
  }

  const bannedSubstrings = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'global',
    'child_process',
    'exec',
    'spawn',
    'mainmodule',
    'reflect',
    'eval',
    'import',
    'this',
    'object',
    'globalthis',
    'arguments',
    'symbol',
    'error',
    'regexp',
    'array',
    'string',
    'number',
    'boolean',
    'map',
    'set',
    'weakmap',
    'weakset',
    'proxy',
    'promise',
    'json',
    'math',
    'date'
  ]

  const lowerDecoded = decoded.toLowerCase()
  for (const banned of bannedSubstrings) {
    if (lowerDecoded.includes(banned)) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        if (!isSafeCode(orderLinesData)) {
          throw new Error('Blocked execution of unsafe code')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
