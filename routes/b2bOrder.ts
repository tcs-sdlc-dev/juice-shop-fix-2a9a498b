/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */


import { type Request, type Response, type NextFunction } from 'express'
import challengeUtils = require('../lib/challengeUtils')

import * as utils from '../lib/utils'
import { challenges } from '../data/datacache'
const security = require('../lib/insecurity')
const Ajv = require('ajv')
const ajv = new Ajv()

module.exports = function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    const orderLineSchema = {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          productId: { type: 'integer' },
          quantity: { type: 'integer', minimum: 1 },
          customerReference: { type: 'string', maxLength: 100 }
        },
        required: ['productId', 'quantity'],
        additionalProperties: false
      },
      maxItems: 100
    }
    const validate = ajv.compile(orderLineSchema)
    try {
      const orderLines = JSON.parse(body.orderLinesData || '[]')
      if (!validate(orderLines)) {
        return res.status(400).json({ error: 'Invalid order lines data' })
      }
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    } catch (err) {
      next(err)
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
