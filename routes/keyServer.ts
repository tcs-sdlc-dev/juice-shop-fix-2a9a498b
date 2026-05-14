/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = path.basename(params.file)  // strip all directory components
    const baseDir = path.resolve('encryptionkeys')
    const resolvedPath = path.resolve(baseDir, file)

    // Containment check: ensure resolved path is within baseDir
    if (
      !file.includes('/') &&
      !file.includes('\\') &&
      !file.includes('\0') &&
      !file.includes('..') &&
      resolvedPath.startsWith(baseDir + path.sep)
    ) {
      res.sendFile(resolvedPath)
    } else {
      res.status(403)
      next(new Error('Invalid file name.'))
    }
  }
}
