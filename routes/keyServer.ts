/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file
    const baseDir = path.resolve('encryptionkeys')
    const resolvedPath = path.resolve(baseDir, file)

    if (!resolvedPath.startsWith(baseDir + path.sep) && resolvedPath !== baseDir) {
      res.status(403)
      next(new Error('Illegal file access detected!'))
      return
    }

    const allowedExtensions = ['.pem', '.key', '.pub', '.crt']
    if (!allowedExtensions.includes(path.extname(file).toLowerCase())) {
      res.status(403)
      next(new Error('File type not permitted!'))
      return
    }

    res.sendFile(resolvedPath)
  }
}
