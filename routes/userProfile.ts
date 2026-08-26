/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

function evaluateUsernameExpression (code: string): string | null {
  if (!code) return null

  // 1. Safe mathematical expressions (only digits, basic math operators, parentheses, and spaces)
  if (/^[0-9+\-*/%().\s]+$/.test(code)) {
    try {
      const result = eval(code) // eslint-disable-line no-eval
      return String(result)
    } catch {
      return null
    }
  }

  // 2. Safe string literals
  const stringMatch = code.match(/^(['"`])([\s\S]*)\1$/)
  if (stringMatch) {
    const quote = stringMatch[1]
    const content = stringMatch[2]

    if (quote === '`' && content.includes('${')) {
      return null
    }

    let escaped = false
    let result = ''
    for (let i = 0; i < content.length; i++) {
      const char = content[i]
      if (escaped) {
        if (char === 'n') result += '\n'
        else if (char === 'r') result += '\r'
        else if (char === 't') result += '\t'
        else if (char === 'f') result += '\f'
        else if (char === 'b') result += '\b'
        else if (char === 'v') result += '\v'
        else if (char === '0') result += '\0'
        else if (char === '\\') result += '\\'
        else if (char === quote) result += quote
        else result += char
        escaped = false
      } else if (char === '\\') {
        escaped = true
      } else {
        if (char === quote) {
          return null
        }
        result += char
      }
    }
    if (escaped) {
      return null
    }
    return result
  }

  return null
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code) {
          throw new Error('Username is null')
        }
        const evaluated = evaluateUsernameExpression(code)
        if (evaluated === null) {
          throw new Error('Invalid or unsafe expression')
        }
        username = evaluated
      } catch (err) {
        username = '\\' + username
      }
    } else {
      username = '\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
