import jwt from 'jsonwebtoken'

export function verifyToken(req, res, next) {
    const header = req.headers.authorization

    if (!header || !header.startsWith('Bearer ')) {
        return res.status(401).json({ error: "Invalid header" })
    }

    const token = header.split(' ')[1]

    try {
        req.user = jwt.verify(token, process.env.JWT_SECRET)
        next() //Passes the step to next thing after middleware
    } catch (error) {
        return res.status(401).json({ error: "Invalid token" })
    }




}