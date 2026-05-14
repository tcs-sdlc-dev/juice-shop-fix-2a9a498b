/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveQuarantineFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    const safeBasename = path.basename(file)
    const allowedPattern = /^[a-zA-Z0-9._-]+$/
    const baseDir = path.resolve('ftp/quarantine')
    const resolvedPath = path.resolve(baseDir, safeBasename)

    if (
      !allowedPattern.test(safeBasename) ||
      !resolvedPath.startsWith(baseDir + path.sep) ||
      safeBasename.includes('..') ||
      safeBasename.includes('\0')
    ) {
      res.status(403)
      next(new Error('Invalid file name.'))
      return
    }
    res.sendFile(resolvedPath)
  }
}
