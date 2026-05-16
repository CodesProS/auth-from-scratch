import 'dotenv/config'
import express from "express";
import cookieParser from 'cookie-parser'
import authRouter from './routes/auth.js'
import protectedRouter from './routes/protected.js'

const app = express()

// Middleware — runs on every request before your routes
app.use(express.json())      // lets you read req.body as JSON
app.use(cookieParser())      // lets you read req.cookies

//Routers
app.use('/auth', authRouter)
app.use('/api', protectedRouter)

app.listen(process.env.PORT, () => {
    console.log(`Server running on port ${process.env.PORT}`)
})