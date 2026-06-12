/* ── Network Sniffer – Frontend Logic ─────────────────────────── */

let eventSource   = null;
let allPackets    = [];   // master list for search filtering
let statsInterval = null;

// ── Boot ────────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  loadInterfaces();
});

// ── Load interfaces from Flask API ─────────────────────────────
async function loadInterfaces() {
  try {
    const res  = await fetch('/api/interfaces');
    const data = await res.json();                // { name: ip, … }
    const sel  = document.getElementById('iface-select');
    sel.innerHTML = '';

    const entries = Object.entries(data);
    if (entries.length === 0) {
      sel.innerHTML = '<option value="">No interfaces found</option>';
      return;
    }

    entries.forEach(([name, ip]) => {
      const opt = document.createElement('option');
      opt.value       = ip;
      opt.textContent = `${name}  (${ip})`;
      sel.appendChild(opt);
    });
  } catch (e) {
    showToast('Could not load interfaces: ' + e.message, 'error');
  }
}

// ── Start capture ───────────────────────────────────────────────
async function startCapture() {
  const ifaceIp = document.getElementById('iface-select').value;
  const filter  = document.getElementById('filter-select').value;

  if (!ifaceIp) { showToast('Please select an interface.', 'error'); return; }

  try {
    const res = await fetch('/api/start', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ interface_ip: ifaceIp, filter: filter || null }),
    });
    const data = await res.json();

    if (data.error) { showToast(data.error, 'error'); return; }

    setStatus('running');
    document.getElementById('btn-start').disabled = true;
    document.getElementById('btn-stop').disabled  = false;

    // Open SSE stream
    eventSource = new EventSource('/stream');
    eventSource.onmessage = (e) => {
      const pkt = JSON.parse(e.data);
      allPackets.push(pkt);
      appendRow(pkt);
      document.getElementById('packet-counter').textContent =
        allPackets.length.toLocaleString() + ' packets';
    };
    eventSource.onerror = () => {
      // SSE reconnects automatically; nothing to do
    };

    // Poll stats every second
    statsInterval = setInterval(refreshStats, 1000);
    showToast('Capture started on ' + ifaceIp, 'success');
  } catch (e) {
    showToast('Failed to start: ' + e.message, 'error');
  }
}

// ── Stop capture ────────────────────────────────────────────────
async function stopCapture() {
  try {
    await fetch('/api/stop', { method: 'POST' });
  } catch (_) {}

  if (eventSource) { eventSource.close(); eventSource = null; }
  if (statsInterval) { clearInterval(statsInterval); statsInterval = null; }

  setStatus('stopped');
  document.getElementById('btn-start').disabled = false;
  document.getElementById('btn-stop').disabled  = true;
  showToast('Capture stopped.', '');
  await refreshStats();
}

// ── Refresh statistics ──────────────────────────────────────────
async function refreshStats() {
  try {
    const res  = await fetch('/api/stats');
    const s    = await res.json();
    if (!s || Object.keys(s).length === 0) return;

    document.getElementById('s-total').textContent = (s.total_packets || 0).toLocaleString();
    document.getElementById('s-bytes').textContent = s.total_bytes_human || '0 B';
    document.getElementById('s-tcp').textContent   = (s.tcp_count  || 0).toLocaleString();
    document.getElementById('s-udp').textContent   = (s.udp_count  || 0).toLocaleString();
    document.getElementById('s-icmp').textContent  = (s.icmp_count || 0).toLocaleString();
    document.getElementById('s-dns').textContent   = (s.dns_count  || 0).toLocaleString();
    document.getElementById('s-arp').textContent   = (s.arp_count  || 0).toLocaleString();
    document.getElementById('s-other').textContent = (s.other_count || 0).toLocaleString();
  } catch (_) {}
}

// ── Append a row to the table ───────────────────────────────────
function appendRow(pkt) {
  const tbody = document.getElementById('packet-tbody');

  // Remove "no packets" placeholder
  const empty = document.getElementById('empty-row');
  if (empty) empty.remove();

  const tr = document.createElement('tr');
  tr.dataset.idx = allPackets.length - 1;
  tr.dataset.search = [
    pkt.src_ip, pkt.dst_ip, pkt.protocol,
    pkt.src_port, pkt.dst_port
  ].join(' ').toLowerCase();

  tr.innerHTML = `
    <td>${pkt.num}</td>
    <td>${pkt.time}</td>
    <td class="src-ip">${pkt.src_ip}</td>
    <td class="port">${pkt.src_port}</td>
    <td class="dst-ip">${pkt.dst_ip}</td>
    <td class="port">${pkt.dst_port}</td>
    <td><span class="proto-badge proto-${pkt.protocol}">${pkt.protocol}</span></td>
    <td>${pkt.ttl}</td>
    <td>${pkt.length} B</td>
    <td class="payload">${escHtml(pkt.ascii ? pkt.ascii.slice(0, 40) : '')}</td>
  `;

  tr.addEventListener('click', () => openDetail(parseInt(tr.dataset.idx)));

  // Apply current search filter
  const q = document.getElementById('search-box').value.toLowerCase();
  if (q && !tr.dataset.search.includes(q)) {
    tr.classList.add('hidden');
  }

  tbody.appendChild(tr);

  // Auto-scroll
  if (document.getElementById('autoscroll').checked) {
    const wrapper = document.getElementById('table-wrapper');
    wrapper.scrollTop = wrapper.scrollHeight;
  }
}

// ── Search / filter table ───────────────────────────────────────
function filterTable() {
  const q     = document.getElementById('search-box').value.toLowerCase().trim();
  const rows  = document.querySelectorAll('#packet-tbody tr[data-search]');
  rows.forEach(tr => {
    tr.classList.toggle('hidden', q !== '' && !tr.dataset.search.includes(q));
  });
}

// ── Clear table ─────────────────────────────────────────────────
function clearTable() {
  allPackets = [];
  const tbody = document.getElementById('packet-tbody');
  tbody.innerHTML = `<tr id="empty-row">
    <td colspan="10" class="empty-msg">No packets yet — click ▶ Start to begin capture</td>
  </tr>`;
  document.getElementById('packet-counter').textContent = '0 packets';
}

// ── Export CSV ──────────────────────────────────────────────────
async function exportCSV() {
  try {
    const res  = await fetch('/api/export/csv', { method: 'POST' });
    const data = await res.json();
    if (data.error) { showToast(data.error, 'error'); return; }
    showToast('CSV saved to: ' + data.path, 'success');
  } catch (e) {
    showToast('Export failed: ' + e.message, 'error');
  }
}

// ── Detail panel ────────────────────────────────────────────────
function openDetail(idx) {
  const pkt = allPackets[idx];
  if (!pkt) return;

  document.getElementById('detail-title').textContent = `Packet #${pkt.num}`;

  const fields = [
    ['Time',             pkt.time],
    ['Source IP',        pkt.src_ip],
    ['Destination IP',   pkt.dst_ip],
    ['Protocol',         pkt.protocol],
    ['Source Port',      pkt.src_port],
    ['Destination Port', pkt.dst_port],
    ['TTL',              pkt.ttl],
    ['Length',           pkt.length + ' bytes'],
  ];

  document.getElementById('detail-grid').innerHTML = fields.map(([k, v]) => `
    <div class="detail-row">
      <span class="dk">${k}</span>
      <span class="dv">${escHtml(String(v))}</span>
    </div>
  `).join('');

  document.getElementById('detail-ascii').textContent = pkt.ascii || '(empty)';
  document.getElementById('detail-hex').textContent   = pkt.hex   || '(empty)';

  document.getElementById('detail-panel').classList.remove('hidden');
  document.getElementById('detail-overlay').classList.remove('hidden');
}

function closeDetail() {
  document.getElementById('detail-panel').classList.add('hidden');
  document.getElementById('detail-overlay').classList.add('hidden');
}

// ── Status badge ────────────────────────────────────────────────
function setStatus(state) {
  const badge = document.getElementById('status-badge');
  badge.className = 'badge';
  if (state === 'running') {
    badge.classList.add('badge-running');
    badge.textContent = '● Capturing';
  } else if (state === 'stopped') {
    badge.classList.add('badge-stopped');
    badge.textContent = '■ Stopped';
  } else {
    badge.classList.add('badge-idle');
    badge.textContent = '● Idle';
  }
}

// ── Toast notifications ─────────────────────────────────────────
let toastTimer = null;
function showToast(msg, type) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className   = 'toast ' + (type || '');
  t.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 3500);
}

// ── Keyboard shortcuts ──────────────────────────────────────────
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeDetail();
});

// ── Helpers ─────────────────────────────────────────────────────
function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
