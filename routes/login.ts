/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import models = require('../models/index')
import { type Request, type Response, type NextFunction } from 'express'
import { type User } from '../data/types'
import { BasketModel } from '../models/basket'
import { UserModel } from '../models/user'
import challengeUtils = require('../lib/challengeUtils')
import config from 'config'
import { challenges } from '../data/datacache'

import * as utils from '../lib/utils'
import bcrypt from 'bcrypt'
const security = require('../lib/insecurity')
const users = require('../data/datacache').users

// vuln-code-snippet start loginAdminChallenge loginBenderChallenge loginJimChallenge
module.exports = function login () {
  function afterLogin (user: { data: User, bid: number }, res: Response, next: NextFunction) {
    verifyPostLoginChallenges(user) // vuln-code-snippet hide-line
    BasketModel.findOrCreate({ where: { UserId: user.data.id } })
      .then(([basket]: [BasketModel, boolean]) => {
        const token = security.authorize(user)
        user.bid = basket.id // keep track of original basket
        security.authenticatedUsers.put(token, user)
        res.json({ authentication: { token, bid: basket.id, umail: user.data.email } })
      }).catch((error: Error) => {
        next(error)
      })
  }

  return (req: Request, res: Response, next: NextFunction) => {
    verifyPreLoginChallenges(req) // vuln-code-snippet hide-line
    models.sequelize.query(
      'SELECT * FROM Users WHERE email = :email AND password = :password AND deletedAt IS NULL',
      {
        replacements: {
          email: req.body.email || '',
          password: security.hash(req.body.password || '')
        },
        model: UserModel,
        plain: true
      }
    ) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
      .then((authenticatedUser) => { // vuln-code-snippet neutral-line loginAdminChallenge loginBenderChallenge loginJimChallenge
        const user = utils.queryResultToJson(authenticatedUser)
        if (user.data?.id && user.data.totpSecret !== '') {
          res.status(401).json({
            status: 'totp_token_required',
            data: {
              tmpToken: security.authorize({
                userId: user.data.id,
                type: 'password_valid_needs_second_factor_token'
              })
            }
          })
        } else if (user.data?.id) {
          // @ts-expect-error FIXME some properties missing in user - vuln-code-snippet hide-line
          afterLogin(user, res, next)
        } else {
          res.status(401).send(res.__('Invalid email or password.'))
        }
      }).catch((error: Error) => {
        next(error)
      })
  }
  // vuln-code-snippet end loginAdminChallenge loginBenderChallenge loginJimChallenge

  // Load expected password hashes from environment variables at module load time
  const challengePasswordHashes = {
    weakPassword: process.env.CHALLENGE_WEAK_PASSWORD_HASH ?? '',
    loginSupport: process.env.CHALLENGE_LOGIN_SUPPORT_HASH ?? '',
    loginRapper: process.env.CHALLENGE_LOGIN_RAPPER_HASH ?? '',
    loginAmy: process.env.CHALLENGE_LOGIN_AMY_HASH ?? '',
    dlpPasswordSpraying: process.env.CHALLENGE_DLP_PASSWORD_SPRAYING_HASH ?? '',
    oauthUserPassword: process.env.CHALLENGE_OAUTH_USER_PASSWORD_HASH ?? ''
  }

  function verifyPreLoginChallenges (req: Request) {
    const { email, password } = req.body
    const domain = config.get<string>('application.domain')
    challengeUtils.solveIf(challenges.weakPasswordChallenge, () => { return email === `admin@${domain}` && bcrypt.compareSync(password, challengePasswordHashes.weakPassword) })
    challengeUtils.solveIf(challenges.loginSupportChallenge, () => { return email === `support@${domain}` && bcrypt.compareSync(password, challengePasswordHashes.loginSupport) })
    challengeUtils.solveIf(challenges.loginRapperChallenge, () => { return email === `mc.safesearch@${domain}` && bcrypt.compareSync(password, challengePasswordHashes.loginRapper) })
    challengeUtils.solveIf(challenges.loginAmyChallenge, () => { return email === `amy@${domain}` && bcrypt.compareSync(password, challengePasswordHashes.loginAmy) })
    challengeUtils.solveIf(challenges.dlpPasswordSprayingChallenge, () => { return email === `J12934@${domain}` && bcrypt.compareSync(password, challengePasswordHashes.dlpPasswordSpraying) })
    challengeUtils.solveIf(challenges.oauthUserPasswordChallenge, () => { return email === 'bjoern.kimminich@gmail.com' && bcrypt.compareSync(password, challengePasswordHashes.oauthUserPassword) })
  }

  function verifyPostLoginChallenges (user: { data: User }) {
    challengeUtils.solveIf(challenges.loginAdminChallenge, () => { return user.data.id === users.admin.id })
    challengeUtils.solveIf(challenges.loginJimChallenge, () => { return user.data.id === users.jim.id })
    challengeUtils.solveIf(challenges.loginBenderChallenge, () => { return user.data.id === users.bender.id })
    challengeUtils.solveIf(challenges.ghostLoginChallenge, () => { return user.data.id === users.chris.id })
    if (challengeUtils.notSolved(challenges.ephemeralAccountantChallenge) && user.data.email === 'acc0unt4nt@' + config.get<string>('application.domain') && user.data.role === 'accounting') {
      UserModel.count({ where: { email: 'acc0unt4nt@' + config.get<string>('application.domain') } }).then((count: number) => {
        if (count === 0) {
          challengeUtils.solve(challenges.ephemeralAccountantChallenge)
        }
      }).catch(() => {
        throw new Error('Unable to verify challenges! Try again')
      })
    }
  }
}
