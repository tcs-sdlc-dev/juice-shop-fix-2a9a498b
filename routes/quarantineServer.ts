/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveQuarantineFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = path.basename(params.file)
    const quarantineDir = path.resolve('ftp/quarantine')
    const resolvedPath = path.resolve(quarantineDir, file)

    if (!resolvedPath.startsWith(quarantineDir + path.sep) && resolvedPath !== quarantineDir) {
      res.status(403)
      next(new Error('Illegal file access detected!'))
      return
    }
    res.sendFile(resolvedPath)
  }
}
