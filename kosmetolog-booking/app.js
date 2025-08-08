const path = require('path');
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const bcrypt = require('bcrypt');
const bodyParser = require('body-parser');
const methodOverride = require('method-override');
const dayjs = require('dayjs');
const ejsMate = require('ejs-mate');

const { db, ensureAdminUser } = require('./db');
const { ensureAuthenticated, ensureRole } = require('./middleware/auth');

const app = express();
const PORT = process.env.PORT || 3000;

// View engine
app.engine('ejs', ejsMate);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Static
app.use('/public', express.static(path.join(__dirname, 'public')));

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(methodOverride('_method'));
app.use(
  session({
    store: new SQLiteStore({ db: 'sessions.sqlite', dir: path.join(__dirname, 'data') }),
    secret: process.env.SESSION_SECRET || 'supersecret_session_key_change_me',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 1000 * 60 * 60 * 8 }, // 8 hours
  })
);

// Expose user and flash messages to templates
app.use((req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  next();
});

function setFlash(req, type, message) {
  req.session.flash = { type, message };
}

// Home
app.get('/', (req, res) => {
  if (req.session.user) {
    return res.redirect('/dashboard');
  }
  res.redirect('/login');
});

// Auth
app.get('/register', (req, res) => {
  res.render('auth/register');
});

app.post('/register', async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password) {
      setFlash(req, 'error', 'Email i hasło są wymagane');
      return res.redirect('/register');
    }

    const userExists = db.prepare('SELECT id FROM users WHERE email = ?').get(email.trim().toLowerCase());
    if (userExists) {
      setFlash(req, 'error', 'Użytkownik z takim emailem już istnieje');
      return res.redirect('/register');
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const insert = db
      .prepare('INSERT INTO users (email, password_hash, role, name) VALUES (?, ?, ?, ?)');
    const info = insert.run(email.trim().toLowerCase(), passwordHash, 'client', name || null);

    req.session.user = { id: info.lastInsertRowid, email: email.trim().toLowerCase(), role: 'client', name: name || null };
    setFlash(req, 'success', 'Rejestracja zakończona sukcesem');
    res.redirect('/dashboard');
  } catch (err) {
    console.error(err);
    setFlash(req, 'error', 'Błąd rejestracji');
    res.redirect('/register');
  }
});

app.get('/login', (req, res) => {
  res.render('auth/login');
});

app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = db.prepare('SELECT id, email, password_hash, role, name FROM users WHERE email = ?').get(email.trim().toLowerCase());
    if (!user) {
      setFlash(req, 'error', 'Nieprawidłowe dane logowania');
      return res.redirect('/login');
    }
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) {
      setFlash(req, 'error', 'Nieprawidłowe dane logowania');
      return res.redirect('/login');
    }
    req.session.user = { id: user.id, email: user.email, role: user.role, name: user.name };
    res.redirect('/dashboard');
  } catch (err) {
    console.error(err);
    setFlash(req, 'error', 'Błąd logowania');
    res.redirect('/login');
  }
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/login');
  });
});

// Dashboard
app.get('/dashboard', ensureAuthenticated, (req, res) => {
  const user = req.session.user;
  if (user.role === 'cosmetolog') {
    // Cosmetologist summary
    const totalSlots = db.prepare('SELECT COUNT(*) as c FROM slots WHERE created_by = ?').get(user.id).c;
    const upcomingBookings = db
      .prepare(
        `SELECT b.id as booking_id, s.starts_at, s.duration_min, u.email as client_email, b.notes
         FROM bookings b
         JOIN slots s ON s.id = b.slot_id
         JOIN users u ON u.id = b.client_id
         WHERE s.starts_at >= ? AND s.created_by = ?
         ORDER BY s.starts_at ASC
         LIMIT 10`
      )
      .all(dayjs().toISOString(), user.id);
    return res.render('dashboard_cosmetologist', { totalSlots, upcomingBookings, dayjs });
  }

  // Client summary
  const myUpcoming = db
    .prepare(
      `SELECT b.id as booking_id, s.starts_at, s.duration_min, b.notes
       FROM bookings b
       JOIN slots s ON s.id = b.slot_id
       WHERE b.client_id = ? AND s.starts_at >= ?
       ORDER BY s.starts_at ASC`
    )
    .all(user.id, dayjs().toISOString());
  res.render('dashboard_client', { myUpcoming, dayjs });
});

// Cosmetologist: manage slots
app.get('/slots', ensureAuthenticated, ensureRole('cosmetolog'), (req, res) => {
  const slots = db
    .prepare(
      `SELECT s.*, (SELECT COUNT(*) FROM bookings b WHERE b.slot_id = s.id) as bookings_count
       FROM slots s WHERE s.created_by = ? ORDER BY s.starts_at DESC`
    )
    .all(req.session.user.id);
  res.render('slots/list', { slots, dayjs });
});

app.get('/slots/new', ensureAuthenticated, ensureRole('cosmetolog'), (req, res) => {
  res.render('slots/new');
});

app.post('/slots', ensureAuthenticated, ensureRole('cosmetolog'), (req, res) => {
  try {
    const { starts_at, duration_min, capacity } = req.body;
    const parsedDuration = parseInt(duration_min, 10) || 60;
    const parsedCapacity = Math.max(1, parseInt(capacity, 10) || 1);
    const isoStart = dayjs(starts_at).toISOString();
    if (!isoStart) {
      setFlash(req, 'error', 'Nieprawidłowa data');
      return res.redirect('/slots/new');
    }
    db
      .prepare('INSERT INTO slots (starts_at, duration_min, capacity, created_by) VALUES (?, ?, ?, ?)')
      .run(isoStart, parsedDuration, parsedCapacity, req.session.user.id);
    setFlash(req, 'success', 'Termin utworzony');
    res.redirect('/slots');
  } catch (e) {
    console.error(e);
    setFlash(req, 'error', 'Nie udało się utworzyć terminu');
    res.redirect('/slots/new');
  }
});

app.delete('/slots/:id', ensureAuthenticated, ensureRole('cosmetolog'), (req, res) => {
  try {
    const { id } = req.params;
    // Only allow delete if no bookings
    const bookingsCount = db.prepare('SELECT COUNT(*) as c FROM bookings WHERE slot_id = ?').get(id).c;
    if (bookingsCount > 0) {
      setFlash(req, 'error', 'Nie można usunąć terminu z rezerwacjami');
      return res.redirect('/slots');
    }
    db.prepare('DELETE FROM slots WHERE id = ? AND created_by = ?').run(id, req.session.user.id);
    setFlash(req, 'success', 'Termin usunięty');
    res.redirect('/slots');
  } catch (e) {
    console.error(e);
    setFlash(req, 'error', 'Błąd usuwania');
    res.redirect('/slots');
  }
});

// Cosmetologist: view all bookings
app.get('/bookings/manage', ensureAuthenticated, ensureRole('cosmetolog'), (req, res) => {
  const bookings = db
    .prepare(
      `SELECT b.id as booking_id, s.starts_at, s.duration_min, u.email as client_email, b.notes
       FROM bookings b
       JOIN slots s ON s.id = b.slot_id
       JOIN users u ON u.id = b.client_id
       WHERE s.created_by = ?
       ORDER BY s.starts_at DESC`
    )
    .all(req.session.user.id);
  res.render('bookings/manage', { bookings, dayjs });
});

// Client: list available slots
app.get('/book', ensureAuthenticated, ensureRole('client'), (req, res) => {
  const slots = db
    .prepare(
      `SELECT s.*, (s.capacity - (SELECT COUNT(*) FROM bookings b WHERE b.slot_id = s.id)) as free_places
       FROM slots s
       WHERE s.starts_at >= ?
       HAVING free_places > 0
       ORDER BY s.starts_at ASC`
    )
    .all(dayjs().toISOString());
  res.render('bookings/new', { slots, dayjs });
});

// Client: create booking
app.post('/book/:slotId', ensureAuthenticated, ensureRole('client'), (req, res) => {
  try {
    const { slotId } = req.params;
    const { notes } = req.body;
    const slot = db.prepare('SELECT *, (capacity - (SELECT COUNT(*) FROM bookings WHERE slot_id = ?)) as free FROM slots WHERE id = ?').get(slotId, slotId);
    if (!slot) {
      setFlash(req, 'error', 'Nie znaleziono terminu');
      return res.redirect('/book');
    }
    if (dayjs(slot.starts_at).isBefore(dayjs())) {
      setFlash(req, 'error', 'Termin już minął');
      return res.redirect('/book');
    }
    if (slot.free <= 0) {
      setFlash(req, 'error', 'Brak wolnych miejsc');
      return res.redirect('/book');
    }
    const already = db
      .prepare('SELECT id FROM bookings WHERE slot_id = ? AND client_id = ?')
      .get(slotId, req.session.user.id);
    if (already) {
      setFlash(req, 'error', 'Masz już rezerwację na ten termin');
      return res.redirect('/book');
    }

    db.prepare('INSERT INTO bookings (slot_id, client_id, notes, created_at) VALUES (?, ?, ?, ?)')
      .run(slotId, req.session.user.id, notes || null, dayjs().toISOString());

    setFlash(req, 'success', 'Rezerwacja utworzona');
    res.redirect('/my-bookings');
  } catch (e) {
    console.error(e);
    setFlash(req, 'error', 'Błąd rezerwacji');
    res.redirect('/book');
  }
});

// Client: list own bookings
app.get('/my-bookings', ensureAuthenticated, ensureRole('client'), (req, res) => {
  const bookings = db
    .prepare(
      `SELECT b.id as booking_id, s.starts_at, s.duration_min, b.notes
       FROM bookings b JOIN slots s ON s.id = b.slot_id
       WHERE b.client_id = ? ORDER BY s.starts_at DESC`
    )
    .all(req.session.user.id);
  res.render('bookings/mine', { bookings, dayjs });
});

// Client: cancel booking
app.delete('/bookings/:id', ensureAuthenticated, ensureRole('client'), (req, res) => {
  try {
    const { id } = req.params;
    const booking = db
      .prepare(
        `SELECT b.id, s.starts_at
         FROM bookings b JOIN slots s ON s.id = b.slot_id
         WHERE b.id = ? AND b.client_id = ?`
      )
      .get(id, req.session.user.id);
    if (!booking) {
      setFlash(req, 'error', 'Nie znaleziono rezerwacji');
      return res.redirect('/my-bookings');
    }
    if (dayjs(booking.starts_at).diff(dayjs(), 'hour') < 24) {
      setFlash(req, 'error', 'Anulacja możliwa najpóźniej 24h przed wizytą');
      return res.redirect('/my-bookings');
    }
    db.prepare('DELETE FROM bookings WHERE id = ? AND client_id = ?').run(id, req.session.user.id);
    setFlash(req, 'success', 'Rezerwacja anulowana');
    res.redirect('/my-bookings');
  } catch (e) {
    console.error(e);
    setFlash(req, 'error', 'Błąd anulowania');
    res.redirect('/my-bookings');
  }
});

// Healthcheck
app.get('/healthz', (_req, res) => {
  res.json({ ok: true });
});

// Initialize DB and start server
ensureAdminUser();

app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});