/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveQuarantineFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = params.file
    const SAFE_FILENAME_RE = /^[a-zA-Z0-9_\-\.]+$/
    const quarantineBase = path.resolve('ftp/quarantine')
    const resolvedPath = path.resolve(quarantineBase, file)

    if (!SAFE_FILENAME_RE.test(file) || !resolvedPath.startsWith(quarantineBase + path.sep)) {
      res.status(403)
      next(new Error('Invalid or disallowed file name.'))
      return
    }
    res.sendFile(resolvedPath)
  }
}
