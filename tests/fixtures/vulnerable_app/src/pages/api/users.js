export default function handler(req, res) {
  const users = db.query('SELECT * FROM users WHERE id = ' + req.query.id)
  res.json(users)
}
