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

    let parsedUrl: URL
    try {
      parsedUrl = new URL(toUrl)
    } catch {
      res.status(406)
      next(new Error('Malformed target URL for redirect: ' + toUrl))
      return
    }

    if (parsedUrl.protocol !== 'https:') {
      res.status(406)
      next(new Error('Only HTTPS redirects are allowed: ' + toUrl))
      return
    }

    if (security.isRedirectAllowed(toUrl)) {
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
  let unintended = true
  for (const allowedUrl of security.redirectAllowlist) {
    try {
      const parsedToUrl = new URL(toUrl)
      const parsedAllowedUrl = new URL(allowedUrl)
      unintended = unintended && !(parsedToUrl.hostname === parsedAllowedUrl.hostname)
    } catch {
      // If URL parsing fails, treat as unintended
    }
  }
  return unintended
}