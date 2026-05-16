import express from 'express';
import db from '../db.js'
import { verifyToken } from '../middleware/auth.js'

const protectedRouter = express.Router();

protectedRouter.get('/profile', verifyToken, async (req, res) => {
    try {
        const result = await db.query(
            'SELECT email, name FROM users WHERE id = $1', [req.user.userId]
        )
        return res.json({ user: result.rows[0] })
    } catch (error) {
        res.status(500).json({ error: "Something went wrong" })
    }

})

export default protectedRouter;