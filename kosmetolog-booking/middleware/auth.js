function ensureAuthenticated(req, res, next) {
  if (req.session && req.session.user) {
    return next();
  }
  req.session.flash = { type: 'error', message: 'Zaloguj się, aby kontynuować' };
  res.redirect('/login');
}

function ensureRole(role) {
  return function (req, res, next) {
    if (req.session && req.session.user && req.session.user.role === role) {
      return next();
    }
    req.session.flash = { type: 'error', message: 'Brak uprawnień' };
    res.redirect('/dashboard');
  };
}

module.exports = { ensureAuthenticated, ensureRole };