const dns = require("node:dns");
dns.setServers(["8.8.8.8", "8.8.4.4"]);


const express = require('express')
const cors = require('cors')
const cookieParser = require('cookie-parser')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
require('dotenv').config()
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb')

const app = express()
const port = process.env.PORT || 5555
const isProd = process.env.NODE_ENV === 'production'

app.use(express.json())
app.use(cookieParser())
app.use(cors({
    origin: process.env.CLIENT_URL,
    credentials: true,
}))

const client = new MongoClient(process.env.MONGODB_URI, {
    serverApi: { version: ServerApiVersion.v1, strict: true, deprecationErrors: true },
})
client.connect().then(() => console.log('connected to MongoDB')).catch(console.dir)

const db = client.db('mygym_db')
const usersCollection = db.collection('user')
const classesCollection = db.collection('classes')
const bookingsCollection = db.collection('bookings')
const favoritesCollection = db.collection('favorites')
const applicationsCollection = db.collection('trainerApplications')
const postsCollection = db.collection('posts')
const commentsCollection = db.collection('comments')
const transactionsCollection = db.collection('transactions')
const notificationsCollection = db.collection('notifications')

const oid = (id) => (ObjectId.isValid(id) ? new ObjectId(id) : null)

// ---------- middlewares ----------
const verifyToken = (req, res, next) => {
    const token = req.cookies?.token
    if (!token) return res.status(401).send({ message: 'Unauthorized' })
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
        if (err) return res.status(401).send({ message: 'Unauthorized' })
        req.decoded = decoded
        next()
    })
}

// loads fresh user from DB, checks role
const verifyRole = (...roles) => async (req, res, next) => {
    const user = await usersCollection.findOne({ email: req.decoded.email })
    if (!user) return res.status(401).send({ message: 'User not found' })
    user.role = user.role || 'user'
    if (roles.length && !roles.includes(user.role)) {
        return res.status(403).send({ message: 'Forbidden' })
    }
    req.user = user
    next()
}

// soft block: blocked users cannot change state
const notBlocked = (req, res, next) => {
    if (req.user?.status === 'blocked') {
        return res.status(403).send({ message: 'Action restricted by Admin' })
    }
    next()
}

const anyUser = verifyRole()
const adminOnly = verifyRole('admin')
const trainerOnly = verifyRole('trainer')
const trainerOrAdmin = verifyRole('trainer', 'admin')

// ---------- auth ----------
app.post('/api/jwt', async (req, res) => {
    const { email } = req.body
    const user = await usersCollection.findOne({ email })
    if (!user) return res.status(404).send({ message: 'User not found' })
    const token = jwt.sign({ email }, process.env.JWT_SECRET, { expiresIn: '7d' })
    res.cookie('token', token, {
        httpOnly: true,
        secure: isProd,
        sameSite: isProd ? 'none' : 'lax',
        maxAge: 7 * 24 * 60 * 60 * 1000,
    }).send({ success: true })
})

app.post('/api/logout', (req, res) => {
    res.clearCookie('token', {
        httpOnly: true,
        secure: isProd,
        sameSite: isProd ? 'none' : 'lax',
    }).send({ success: true })
})

// ---------- users ----------
app.get('/api/users/me', verifyToken, anyUser, (req, res) => {
    res.send(req.user)
})

app.get('/api/users', verifyToken, adminOnly, async (req, res) => {
    const query = {}
    if (req.query.role) query.role = req.query.role
    const users = await usersCollection.find(query).toArray()
    res.send(users)
})

// block / unblock
app.patch('/api/users/status/:id', verifyToken, adminOnly, async (req, res) => {
    const { status } = req.body // 'blocked' | 'active'
    const result = await usersCollection.updateOne(
        { _id: oid(req.params.id) },
        { $set: { status } }
    )
    res.send(result)
})

// make admin
app.patch('/api/users/make-admin/:id', verifyToken, adminOnly, async (req, res) => {
    const result = await usersCollection.updateOne(
        { _id: oid(req.params.id) },
        { $set: { role: 'admin' } }
    )
    res.send(result)
})

// ---------- trainer applications ----------
app.post('/api/trainer-applications', verifyToken, anyUser, notBlocked, async (req, res) => {
    if (req.user.role !== 'user') return res.status(400).send({ message: 'Only users can apply' })
    const existing = await applicationsCollection.findOne({ email: req.user.email, status: 'pending' })
    if (existing) return res.status(409).send({ message: 'Application already pending' })

    const { experience, specialty } = req.body
    const result = await applicationsCollection.insertOne({
        email: req.user.email,
        name: req.user.name,
        image: req.user.image,
        experience,
        specialty,
        status: 'pending',
        feedback: '',
        createdAt: new Date(),
    })
    res.send(result)
})

// my latest application
app.get('/api/trainer-applications/me', verifyToken, anyUser, async (req, res) => {
    const list = await applicationsCollection
        .find({ email: req.user.email })
        .sort({ createdAt: -1 })
        .limit(1)
        .toArray()
    res.send(list[0] || null)
})

// pending applications (admin)
app.get('/api/trainer-applications', verifyToken, adminOnly, async (req, res) => {
    const result = await applicationsCollection.find({ status: 'pending' }).sort({ createdAt: -1 }).toArray()
    res.send(result)
})

// approve
app.patch('/api/trainer-applications/approve/:id', verifyToken, adminOnly, async (req, res) => {
    const application = await applicationsCollection.findOne({ _id: oid(req.params.id) })
    if (!application) return res.status(404).send({ message: 'Not found' })
    const feedback = req.body.feedback || ''

    await applicationsCollection.updateOne(
        { _id: application._id },
        { $set: { status: 'approved', feedback } }
    )
    await usersCollection.updateOne({ email: application.email }, { $set: { role: 'trainer' } })
    await notificationsCollection.insertOne({
        email: application.email,
        message: 'Congratulations! Your trainer application has been approved.',
        read: false,
        createdAt: new Date(),
    })
    res.send({ success: true })
})

// reject
app.patch('/api/trainer-applications/reject/:id', verifyToken, adminOnly, async (req, res) => {
    const result = await applicationsCollection.updateOne(
        { _id: oid(req.params.id) },
        { $set: { status: 'rejected', feedback: req.body.feedback || '' } }
    )
    res.send(result)
})

// all trainers (admin)
app.get('/api/trainers', verifyToken, adminOnly, async (req, res) => {
    const result = await usersCollection.find({ role: 'trainer' }).toArray()
    res.send(result)
})

// demote trainer
app.patch('/api/trainers/demote/:id', verifyToken, adminOnly, async (req, res) => {
    const result = await usersCollection.updateOne(
        { _id: oid(req.params.id) },
        { $set: { role: 'user' } }
    )
    res.send(result)
})

// ---------- notifications ----------
app.get('/api/notifications', verifyToken, anyUser, async (req, res) => {
    const result = await notificationsCollection.find({ email: req.user.email }).sort({ createdAt: -1 }).toArray()
    res.send(result)
})

app.patch('/api/notifications/read', verifyToken, anyUser, async (req, res) => {
    const result = await notificationsCollection.updateMany({ email: req.user.email }, { $set: { read: true } })
    res.send(result)
})

// ---------- classes ----------
// public: approved classes, search ($regex), filter ($in), pagination
app.get('/api/classes', async (req, res) => {
    const { search, category, page = 1, limit = 8 } = req.query
    const query = { status: 'approved' }
    if (search) query.name = { $regex: search, $options: 'i' }
    if (category) query.category = { $in: category.split(',') }

    const p = Math.max(parseInt(page), 1)
    const l = Math.max(parseInt(limit), 1)
    const total = await classesCollection.countDocuments(query)
    const classes = await classesCollection
        .find(query)
        .sort({ createdAt: -1 })
        .skip((p - 1) * l)
        .limit(l)
        .toArray()
    res.send({ classes, total, totalPages: Math.ceil(total / l), page: p })
})

// public: featured classes (by booking count)
app.get('/api/classes/featured', async (req, res) => {
    const result = await classesCollection
        .find({ status: 'approved' })
        .sort({ bookingCount: -1 })
        .limit(6)
        .toArray()
    res.send(result)
})

// public: categories
app.get('/api/categories', async (req, res) => {
    const result = await classesCollection.distinct('category', { status: 'approved' })
    res.send(result)
})

// admin: all classes
app.get('/api/admin/classes', verifyToken, adminOnly, async (req, res) => {
    const result = await classesCollection.find().sort({ createdAt: -1 }).toArray()
    res.send(result)
})

// trainer: my classes
app.get('/api/my/classes', verifyToken, trainerOnly, async (req, res) => {
    const result = await classesCollection.find({ trainerEmail: req.user.email }).sort({ createdAt: -1 }).toArray()
    res.send(result)
})

// class details (private)
app.get('/api/classes/:id', verifyToken, async (req, res) => {
    const result = await classesCollection.findOne({ _id: oid(req.params.id) })
    res.send(result || {})
})

// add class (status defaults to pending)
app.post('/api/classes', verifyToken, trainerOnly, notBlocked, async (req, res) => {
    const data = req.body
    const result = await classesCollection.insertOne({
        ...data,
        price: Number(data.price),
        trainerName: req.user.name,
        trainerEmail: req.user.email,
        trainerImage: req.user.image,
        status: 'pending',
        bookingCount: 0,
        createdAt: new Date(),
    })
    res.send(result)
})

// update class
app.patch('/api/classes/:id', verifyToken, trainerOnly, notBlocked, async (req, res) => {
    const { _id, status, bookingCount, trainerEmail, ...data } = req.body
    if (data.price) data.price = Number(data.price)
    const result = await classesCollection.updateOne(
        { _id: oid(req.params.id), trainerEmail: req.user.email },
        { $set: { ...data, updatedAt: new Date() } }
    )
    res.send(result)
})

// delete class (trainer own)
app.delete('/api/classes/:id', verifyToken, trainerOnly, async (req, res) => {
    const result = await classesCollection.deleteOne({ _id: oid(req.params.id), trainerEmail: req.user.email })
    res.send(result)
})

// students of a class (trainer)
app.get('/api/classes/:id/students', verifyToken, trainerOnly, async (req, res) => {
    const cls = await classesCollection.findOne({ _id: oid(req.params.id), trainerEmail: req.user.email })
    if (!cls) return res.status(403).send({ message: 'Forbidden' })
    const result = await bookingsCollection
        .find({ classId: req.params.id })
        .project({ userName: 1, userEmail: 1 })
        .toArray()
    res.send(result)
})

// admin: approve / reject
app.patch('/api/admin/classes/status/:id', verifyToken, adminOnly, async (req, res) => {
    const { status } = req.body // 'approved' | 'rejected'
    const result = await classesCollection.updateOne({ _id: oid(req.params.id) }, { $set: { status } })
    res.send(result)
})

// admin: delete class
app.delete('/api/admin/classes/:id', verifyToken, adminOnly, async (req, res) => {
    const result = await classesCollection.deleteOne({ _id: oid(req.params.id) })
    res.send(result)
})

// ---------- favorites ----------
app.post('/api/favorites', verifyToken, anyUser, notBlocked, async (req, res) => {
    const { classId } = req.body
    const exists = await favoritesCollection.findOne({ userEmail: req.user.email, classId })
    if (exists) return res.status(409).send({ message: 'Already in favorites' })
    const cls = await classesCollection.findOne({ _id: oid(classId) })
    if (!cls) return res.status(404).send({ message: 'Class not found' })
    const result = await favoritesCollection.insertOne({
        userEmail: req.user.email,
        classId,
        name: cls.name,
        image: cls.image,
        category: cls.category,
        trainerName: cls.trainerName,
        price: cls.price,
        createdAt: new Date(),
    })
    res.send(result)
})

app.get('/api/favorites', verifyToken, anyUser, async (req, res) => {
    const result = await favoritesCollection.find({ userEmail: req.user.email }).toArray()
    res.send(result)
})

app.get('/api/favorites/check/:classId', verifyToken, anyUser, async (req, res) => {
    const exists = await favoritesCollection.findOne({ userEmail: req.user.email, classId: req.params.classId })
    res.send({ favorite: !!exists })
})

app.delete('/api/favorites/:id', verifyToken, anyUser, async (req, res) => {
    const result = await favoritesCollection.deleteOne({ _id: oid(req.params.id), userEmail: req.user.email })
    res.send(result)
})

app.delete('/api/favorites/class/:classId', verifyToken, anyUser, async (req, res) => {
    const result = await favoritesCollection.deleteOne({ classId: req.params.classId, userEmail: req.user.email })
    res.send(result)
})

// ---------- bookings & payment (no Stripe) ----------
// has user booked this class?
app.get('/api/bookings/check/:classId', verifyToken, anyUser, async (req, res) => {
    const exists = await bookingsCollection.findOne({ userEmail: req.user.email, classId: req.params.classId })
    res.send({ booked: !!exists })
})

// book class: payment page submits here, transaction saved
app.post('/api/bookings', verifyToken, anyUser, notBlocked, async (req, res) => {
    const { classId } = req.body
    const cls = await classesCollection.findOne({ _id: oid(classId) })
    if (!cls) return res.status(404).send({ message: 'Class not found' })

    const booked = await bookingsCollection.findOne({ userEmail: req.user.email, classId })
    if (booked) return res.status(409).send({ message: 'You have already booked this class' })

    const transactionId = 'TXN-' + crypto.randomBytes(6).toString('hex').toUpperCase()

    const booking = await bookingsCollection.insertOne({
        classId,
        className: cls.name,
        trainerName: cls.trainerName,
        trainerEmail: cls.trainerEmail,
        schedule: cls.schedule,
        userEmail: req.user.email,
        userName: req.user.name,
        price: cls.price,
        transactionId,
        createdAt: new Date(),
    })
    await transactionsCollection.insertOne({
        userEmail: req.user.email,
        classId,
        className: cls.name,
        amount: cls.price,
        transactionId,
        date: new Date(),
    })
    await classesCollection.updateOne({ _id: cls._id }, { $inc: { bookingCount: 1 } })
    res.send({ ...booking, transactionId })
})

// my booked classes
app.get('/api/bookings', verifyToken, anyUser, async (req, res) => {
    const result = await bookingsCollection.find({ userEmail: req.user.email }).sort({ createdAt: -1 }).toArray()
    res.send(result)
})

// admin: transactions
app.get('/api/transactions', verifyToken, adminOnly, async (req, res) => {
    const result = await transactionsCollection.find().sort({ date: -1 }).toArray()
    res.send(result)
})

// ---------- forum posts ----------
// public: paginated list
app.get('/api/posts', async (req, res) => {
    const { page = 1, limit = 6 } = req.query
    const p = Math.max(parseInt(page), 1)
    const l = Math.max(parseInt(limit), 1)
    const total = await postsCollection.countDocuments()
    const posts = await postsCollection
        .find()
        .sort({ createdAt: -1 })
        .skip((p - 1) * l)
        .limit(l)
        .toArray()
    res.send({ posts, total, totalPages: Math.ceil(total / l), page: p })
})

// public: latest posts for home
app.get('/api/posts/latest', async (req, res) => {
    const result = await postsCollection.find().sort({ createdAt: -1 }).limit(4).toArray()
    res.send(result)
})

// my posts (trainer/admin)
app.get('/api/my/posts', verifyToken, trainerOrAdmin, async (req, res) => {
    const result = await postsCollection.find({ authorEmail: req.user.email }).sort({ createdAt: -1 }).toArray()
    res.send(result)
})

// admin: all posts
app.get('/api/admin/posts', verifyToken, adminOnly, async (req, res) => {
    const result = await postsCollection.find().sort({ createdAt: -1 }).toArray()
    res.send(result)
})

// post details (private)
app.get('/api/posts/:id', verifyToken, async (req, res) => {
    const result = await postsCollection.findOne({ _id: oid(req.params.id) })
    res.send(result || {})
})

// create post (trainer/admin)
app.post('/api/posts', verifyToken, trainerOrAdmin, notBlocked, async (req, res) => {
    const { title, image, description } = req.body
    const result = await postsCollection.insertOne({
        title,
        image,
        description,
        authorName: req.user.name,
        authorEmail: req.user.email,
        authorRole: req.user.role,
        likes: [],
        dislikes: [],
        createdAt: new Date(),
    })
    res.send(result)
})

// delete post (owner or admin)
app.delete('/api/posts/:id', verifyToken, trainerOrAdmin, async (req, res) => {
    const filter = { _id: oid(req.params.id) }
    if (req.user.role !== 'admin') filter.authorEmail = req.user.email
    const result = await postsCollection.deleteOne(filter)
    if (result.deletedCount) await commentsCollection.deleteMany({ postId: req.params.id })
    res.send(result)
})

// like / dislike (one vote per user)
app.patch('/api/posts/:id/vote', verifyToken, anyUser, notBlocked, async (req, res) => {
    const { type } = req.body // 'like' | 'dislike'
    const post = await postsCollection.findOne({ _id: oid(req.params.id) })
    if (!post) return res.status(404).send({ message: 'Post not found' })
    const email = req.user.email
    const field = type === 'like' ? 'likes' : 'dislikes'
    const other = type === 'like' ? 'dislikes' : 'likes'

    if ((post[field] || []).includes(email)) {
        return res.status(409).send({ message: `You already ${type}d this post` })
    }
    const result = await postsCollection.updateOne(
        { _id: post._id },
        { $addToSet: { [field]: email }, $pull: { [other]: email } }
    )
    res.send(result)
})

// ---------- comments ----------
app.get('/api/posts/:id/comments', verifyToken, async (req, res) => {
    const result = await commentsCollection.find({ postId: req.params.id }).sort({ createdAt: 1 }).toArray()
    res.send(result)
})

// comment or reply (parentId optional)
app.post('/api/posts/:id/comments', verifyToken, anyUser, notBlocked, async (req, res) => {
    const { text, parentId = null } = req.body
    if (!text?.trim()) return res.status(400).send({ message: 'Comment is empty' })
    const result = await commentsCollection.insertOne({
        postId: req.params.id,
        parentId,
        text,
        userEmail: req.user.email,
        userName: req.user.name,
        userImage: req.user.image,
        createdAt: new Date(),
    })
    res.send(result)
})

app.patch('/api/comments/:id', verifyToken, anyUser, notBlocked, async (req, res) => {
    const result = await commentsCollection.updateOne(
        { _id: oid(req.params.id), userEmail: req.user.email },
        { $set: { text: req.body.text, edited: true, updatedAt: new Date() } }
    )
    res.send(result)
})

app.delete('/api/comments/:id', verifyToken, anyUser, async (req, res) => {
    const result = await commentsCollection.deleteOne({ _id: oid(req.params.id), userEmail: req.user.email })
    if (result.deletedCount) await commentsCollection.deleteMany({ parentId: req.params.id })
    res.send(result)
})

// ---------- dashboard stats ----------
app.get('/api/stats/user', verifyToken, anyUser, async (req, res) => {
    const email = req.user.email
    const [totalBooked, totalFavorites] = await Promise.all([
        bookingsCollection.countDocuments({ userEmail: email }),
        favoritesCollection.countDocuments({ userEmail: email }),
    ])
    res.send({ totalBooked, totalFavorites })
})

app.get('/api/stats/trainer', verifyToken, trainerOnly, async (req, res) => {
    const email = req.user.email
    const [totalClasses, totalStudents] = await Promise.all([
        classesCollection.countDocuments({ trainerEmail: email }),
        bookingsCollection.countDocuments({ trainerEmail: email }),
    ])
    res.send({ totalClasses, totalStudents })
})

app.get('/api/stats/admin', verifyToken, adminOnly, async (req, res) => {
    const [totalUsers, totalClasses, totalBooked, revenue, byCategory, byDay] = await Promise.all([
        usersCollection.countDocuments(),
        classesCollection.countDocuments(),
        bookingsCollection.countDocuments(),
        transactionsCollection.aggregate([{ $group: { _id: null, total: { $sum: '$amount' } } }]).toArray(),
        classesCollection.aggregate([{ $group: { _id: '$category', count: { $sum: 1 } } }]).toArray(),
        transactionsCollection.aggregate([
            { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$date' } }, revenue: { $sum: '$amount' } } },
            { $sort: { _id: 1 } },
        ]).toArray(),
    ])
    res.send({
        totalUsers,
        totalClasses,
        totalBooked,
        totalRevenue: revenue[0]?.total || 0,
        byCategory,
        byDay,
    })
})

app.get('/', (req, res) => {
    res.send('MyGym server is running.')
})

app.listen(port, () => {
    console.log(`Server running at port: ${port}`)
})

module.exports = app