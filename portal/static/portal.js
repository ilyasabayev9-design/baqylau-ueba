// Демо-режим: подстановка логина и пароля по клику на строку таблицы учётных записей.
(function () {
  var password = document.getElementById('demo-password');
  document.querySelectorAll('tr.pick').forEach(function (row) {
    function pick() {
      document.getElementById('username').value = row.dataset.username;
      if (password) document.getElementById('password').value = password.textContent;
      document.querySelectorAll('tr.pick.on').forEach(function (r) { r.classList.remove('on'); });
      row.classList.add('on');
      document.getElementById('username').scrollIntoView({ block: 'center', behavior: 'smooth' });
    }
    row.addEventListener('click', pick);
    row.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
  });
})();
