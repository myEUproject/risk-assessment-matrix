const risks = [
  { asset: 'Персональні дані', tag: 'students', threat: 'SQL Injection витік даних', p: 4, i: 5, ctrl: 'Prepared statements, валідація вводу, WAF' },
  { asset: 'Персональні дані', tag: 'students', threat: 'Несанкціонований доступ до API', p: 3, i: 5, ctrl: 'JWT авторизація, RBAC, rate limiting' },
  { asset: 'Персональні дані', tag: 'students', threat: 'Передача даних без шифрування', p: 4, i: 4, ctrl: "TLS 1.3, HTTPS обов'язково" },
  { asset: 'Оцінки', tag: 'grades', threat: 'Підробка оцінки викладачем', p: 2, i: 5, ctrl: 'Audit log, підпис змін, розмежування ролей' },
  { asset: 'Оцінки', tag: 'grades', threat: 'IDOR — доступ до чужих оцінок', p: 3, i: 4, ctrl: 'Перевірка ownership у кожному запиті' },
  { asset: 'Оцінки', tag: 'grades', threat: 'Масова зміна через SQL Injection', p: 3, i: 5, ctrl: 'Prepared statements, транзакції, backup' },
  { asset: 'Сервер БД', tag: 'db', threat: 'Brute-force паролю БД', p: 2, i: 5, ctrl: 'Складний пароль, мережева ізоляція, no public port' },
  { asset: 'Сервер БД', tag: 'db', threat: 'Вразливість ncurses CVE-2025-69720', p: 2, i: 4, ctrl: 'Видалити ncurses з образу, оновити базовий образ' },
  { asset: 'Сервер БД', tag: 'db', threat: 'Запуск контейнера як root', p: 3, i: 4, ctrl: 'USER appuser в Dockerfile, cap_drop ALL' },
  { asset: 'JWT-токени', tag: 'jwt', threat: 'Слабкий секрет (< 32 байти)', p: 4, i: 5, ctrl: 'Мінімум 256-bit секрет, зберігати в env' },
  { asset: 'JWT-токени', tag: 'jwt', threat: 'Відсутність expiration токена', p: 3, i: 4, ctrl: 'exp: 15 хв access, 7 днів refresh' },
  { asset: 'JWT-токени', tag: 'jwt', threat: 'Перехоплення токена (MITM)', p: 3, i: 5, ctrl: 'HTTPS, HttpOnly cookies, SameSite=Strict' },
];

function riskLevel(r) {
  if (r >= 15) return 'critical';
  if (r >= 9) return 'high';
  return 'medium';
}

function riskColor(r) {
  const l = riskLevel(r);
  return l === 'critical' ? 'badge-red' : l === 'high' ? 'badge-amber' : 'badge-green';
}

function riskLabel(r) {
  const l = riskLevel(r);
  return l === 'critical' ? 'Критичний' : l === 'high' ? 'Високий' : 'Середній';
}

function barColor(r) {
  const l = riskLevel(r);
  return l === 'critical' ? '#ef4444' : l === 'high' ? '#f59e0b' : '#22c55e';
}

let current = 'all';

function render(tag) {
  const tbody = document.getElementById('tbody');
  const rows = tag === 'all' ? risks : risks.filter((r) => r.tag === tag);
  let cc = 0;
  let hh = 0;
  let mm = 0;

  risks.forEach((r) => {
    const rv = r.p * r.i;
    const l = riskLevel(rv);
    if (l === 'critical') cc++;
    else if (l === 'high') hh++;
    else mm++;
  });

  document.getElementById('cnt-critical').textContent = cc;
  document.getElementById('cnt-high').textContent = hh;
  document.getElementById('cnt-med').textContent = mm;

  tbody.innerHTML = rows
    .map((r) => {
      const rv = r.p * r.i;
      const level = riskLevel(rv);
      return `<tr class="risk-row ${level}">
      <td style="font-weight:500;font-size:12px">${r.asset}</td>
      <td>${r.threat}</td>
      <td style="text-align:center;font-weight:600">${r.p}</td>
      <td style="text-align:center;font-weight:600">${r.i}</td>
      <td>
        <span class="badge ${riskColor(rv)}">${rv} — ${riskLabel(rv)}</span>
        <div class="risk-bar" style="background:${barColor(rv)};width:${Math.round((rv / 25) * 100)}%"></div>
      </td>
      <td style="color:#94a3b8">${r.ctrl}</td>
    </tr>`;
    })
    .join('');
}

function filter(tag) {
  current = tag;
  document.querySelectorAll('#filters button').forEach((b) => {
    b.classList.toggle('active', b.dataset.f === tag);
  });
  render(tag);
}

document.querySelectorAll('#filters button').forEach((btn) => {
  btn.addEventListener('click', () => filter(btn.dataset.f));
});

render('all');
