/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveQuarantineFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = path.basename(params.file)
    const baseDir = path.resolve('ftp/quarantine')
    const resolvedPath = path.resolve(baseDir, file)

    if (!/^[a-zA-Z0-9_\-]+\.[a-zA-Z0-9]+$/.test(file)) {
      res.status(403)
      next(new Error('Invalid file name!'))
      return
    }

    if (!resolvedPath.startsWith(baseDir + path.sep) && resolvedPath !== baseDir) {
      res.status(403)
      next(new Error('Invalid file path!'))
      return
    }

    res.sendFile(resolvedPath)
  }
}
