/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */


import { type Request, type Response, type NextFunction } from 'express'
import challengeUtils = require('../lib/challengeUtils')

import * as utils from '../lib/utils'
import { challenges } from '../data/datacache'
const security = require('../lib/insecurity')
import { z } from 'zod'

module.exports = function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const OrderLineSchema = z.array(z.object({
        productId: z.number().int().positive(),
        quantity: z.number().int().positive().max(1000),
        customerReference: z.string().max(100).optional()
      }))
      let rawData = body.orderLinesData
      if (typeof rawData === 'string') {
        try {
          rawData = JSON.parse(rawData)
        } catch {
          res.status(400).json({ error: 'Invalid order lines data' })
          return
        }
      }
      const parsedOrderLines = OrderLineSchema.safeParse(rawData)
      if (!parsedOrderLines.success) {
        res.status(400).json({ error: 'Invalid order lines data' })
        return
      }
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    } else {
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
