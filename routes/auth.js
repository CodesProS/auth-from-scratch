import express from 'express'
import bcrypt from 'bcrypt'
import crypto from 'crypto'
import jwt from 'jsonwebtoken'
import db from '../db.js'

const authRouter = express.Router();

authRouter.post('/register', async (req, res) => {
    const { username, email, password } = req.body

    if (!username || !email || !password) {
        return res.status(400).json({ error: "All fields required" })
    }

    const existing = await db.query(
        "SELECT id FROM users WHERE email = $1 ", [email]
    )

    if (existing.rows.length > 0) {
        return res.status(409).json({ error: "Email already taken" })
    }

    const hash = await bcrypt.hash(password, 12)

    const result = await db.query(
        'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email',
        [username, email, hash]
    )

    res.status(201).json({ user: result.rows[0] })
})

authRouter.post("/login", async (req, res) => {

    try {

        const { username, email, password } = req.body

        if (!email || !password) {
            return res.status(400).json({ error: "All fields required" })
        }

        const actual_password = await db.query(
            'SELECT password_hash, id from users WHERE email = $1', [email]
        )

        if (actual_password.rows.length == 0) {
            return res.status(401).json({ error: "Invalid credentials" })
        }

        const valid = await bcrypt.compare(password, actual_password.rows[0].password_hash)

        if (!valid) {
            return res.status(401).json({ error: "Invalid credentials" })
        }

        //Generate refresh token
        const refresh_token = crypto.randomBytes(40).toString('hex')

        //Access token
        const accessToken = jwt.sign(
            { userId: actual_password.rows[0].id },           // payload
            process.env.JWT_SECRET,        // secret
            { expiresIn: '15m' }           // expiry
        )

        const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)

        const hash_token = crypto.createHash('sha256').update(refresh_token).digest('hex')


        await db.query(
            "INSERT INTO refresh_tokens(token_hash, user_id, expires_at) VALUES($1, $2, $3)",
            [hash_token, actual_password.rows[0].id, expiresAt]
        )

        res.cookie('refresh_token', refresh_token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict',
            maxAge: 30 * 24 * 60 * 60 * 1000
        })

        res.status(200).json({ accessToken })
    } catch (err) {
        console.error(err)
        res.status(500).json({ error: "Something went wrong" })
    }
})

authRouter.post('/refresh', async (req, res) => {
    const refresh_token = req.cookies.refresh_token

    if (!refresh_token) {
        return res.status(401).json({ error: 'Authentication failed' })
    }

    const hash_token = crypto.createHash('sha256').update(refresh_token).digest('hex')

    const expired = await db.query(
        'SELECT user_id, expires_at FROM refresh_tokens WHERE token_hash = $1', [hash_token]
    )

    if (expired.rows.length === 0 || new Date(expired.rows[0].expires_at) < new Date()) {
        return res.status(401).json({ error: 'Authentication failed' })
    }

    const id = expired.rows[0].user_id

    await db.query(
        'DELETE FROM refresh_tokens WHERE token_hash = $1', [hash_token]
    )

    //Generate new refresh token
    const new_refresh_token = crypto.randomBytes(40).toString('hex')
    const new_hash_token = crypto.createHash('sha256').update(new_refresh_token).digest('hex')

    //Access token
    const accessToken = jwt.sign(
        { userId: id },           // payload
        process.env.JWT_SECRET,        // secret
        { expiresIn: '15m' }           // expiry
    )

    const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)

    await db.query(
        "INSERT INTO refresh_tokens(token_hash, user_id, expires_at) VALUES($1, $2, $3)",
        [new_hash_token, id, expiresAt]
    )

    res.cookie('refresh_token', new_refresh_token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 30 * 24 * 60 * 60 * 1000
    })

    res.status(200).json({ accessToken })

})

authRouter.post('/logout', async (req, res) => {
    try {
        const refresh_token = req.cookies.refresh_token

        if (refresh_token) {
            const hash_token = crypto.createHash('sha256').update(refresh_token).digest('hex')
            await db.query('DELETE FROM refresh_tokens WHERE token_hash = $1', [hash_token])
        }

        res.clearCookie('refresh_token')
        res.json({ message: 'Logged out' })
    } catch (err) {
        console.error(err)
        res.status(500).json({ error: 'Something went wrong' })
    }
})

export default authRouter;