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
  return ({ query, ip }: Request, res: Response, next: NextFunction) => {
    const toUrl: string = query.to as string
    if (isRedirectAllowed(toUrl)) {
      challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
      challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(toUrl) })
      console.info(`Redirect attempt from IP ${ip} to URL: ${toUrl}`)
      res.redirect(toUrl)
    } else {
      console.warn(`Blocked redirect attempt from IP ${ip} to URL: ${toUrl}`)
      res.status(406)
      next(new Error('Unrecognized target URL for redirect: ' + toUrl))
    }
  }
}


function isRedirectAllowed (url: string): boolean {
  try {
    const parsed = new URL(url)
    if (parsed.username || parsed.password || url.includes('@')) return false
    return security.redirectAllowlist.some((allowed: string) => url === allowed)
  } catch {
    return false
  }
}

function isUnintendedRedirect (toUrl: string): boolean {
  try {
    const parsed = new URL(toUrl)
    if (parsed.username || parsed.password || toUrl.includes('@')) return true
    return !security.redirectAllowlist.some(
      (allowed: string) => {
        try {
          return new URL(allowed).origin === parsed.origin && toUrl === allowed
        } catch {
          return false
        }
      }
    )
  } catch {
    return true
  }
}

