/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveLogFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file
    const baseDir = path.resolve('logs')

    if (!/^[a-zA-Z0-9_\-]+\.log$/.test(file)) {
      res.status(403)
      return next(new Error('Invalid file name.'))
    }

    const resolvedPath = path.resolve(baseDir, file)

    if (!resolvedPath.startsWith(baseDir + path.sep)) {
      res.status(403)
      return next(new Error('Access denied.'))
    }

    res.sendFile(resolvedPath)
  }
}
