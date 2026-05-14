/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import utils = require('../lib/utils')
import challengeUtils = require('../lib/challengeUtils')
import { type Request, type Response, type NextFunction } from 'express'
import { challenges } from '../data/datacache'

const security = require('../lib/insecurity')

module.exports = function performRedirect () {
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const toUrl: string = query.to as string
    if (!toUrl || typeof toUrl !== 'string') {
      res.status(400)
      return next(new Error('Missing or invalid redirect target'))
    }
    let parsedUrl: URL
    try {
      parsedUrl = new URL(toUrl)
    } catch {
      res.status(400)
      return next(new Error('Malformed redirect target URL: ' + toUrl))
    }
    const targetOrigin = parsedUrl.origin
    const isAllowed = security.redirectAllowlist.some((allowed: string) => {
      try {
        return new URL(allowed).origin === targetOrigin
      } catch {
        return false
      }
    })
    if (isAllowed) {
      challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
      challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(toUrl) })
      res.redirect(toUrl)
    } else {
      res.status(406)
      next(new Error('Unrecognized target URL for redirect: ' + toUrl))
    }
  }
}

function isUnintendedRedirect (toUrl: string) {
  try {
    const targetOrigin = new URL(toUrl).origin
    for (const allowedUrl of security.redirectAllowlist) {
      try {
        if (new URL(allowedUrl).origin === targetOrigin) return false
      } catch {
        // skip malformed allowlist entry
      }
    }
    return true
  } catch {
    return true
  }
}
