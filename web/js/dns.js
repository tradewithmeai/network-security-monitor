// DNS page - DNS query log + summary

let dnsPage = 1;
let dnsPerPage = 50;
let dnsDomainFilter = '';
let dnsPlaintextOnly = false;

async function loadDns() {
    const page = document.getElementById('page-dns');

    if (!document.getElementById('dns-tbody')) {
        page.innerHTML = `
            <div class="page-header">
                <h1>DNS Queries</h1>
                <p>DNS traffic analysis and leak detection</p>
            </div>
            <div class="stats-grid" id="dns-stats">
                <div class="stat-card">
                    <div class="label">Total Queries</div>
                    <div class="value" id="dns-total">--</div>
                </div>
                <div class="stat-card">
                    <div class="label">Plaintext DNS</div>
                    <div class="value high" id="dns-plaintext">--</div>
                </div>
                <div class="stat-card">
                    <div class="label">External DNS</div>
                    <div class="value medium" id="dns-external">--</div>
                </div>
            </div>
            <div class="chart-grid">
                <div class="chart-card">
                    <h3>Top Queried Domains</h3>
                    <div id="dns-top-domains" class="list-card-content">
                        <div class="empty-state">Loading...</div>
                    </div>
                </div>
                <div class="chart-card">
                    <h3>Top Devices by DNS</h3>
                    <div id="dns-top-devices" class="list-card-content">
                        <div class="empty-state">Loading...</div>
                    </div>
                </div>
            </div>
            <div class="table-card">
                <div class="table-header">
                    <h3>Query Log</h3>
                    <div class="table-controls">
                        <input type="text" id="dns-domain-input" placeholder="Filter domain..."
                            class="input-filter"
                            onkeydown="if(event.key==='Enter'){dnsDomainFilter=this.value;dnsPage=1;fetchDnsQueries();}">
                        <label class="checkbox-label">
                            <input type="checkbox" id="dns-plaintext-cb"
                                onchange="dnsPlaintextOnly=this.checked;dnsPage=1;fetchDnsQueries();">
                            Plaintext only
                        </label>
                    </div>
                </div>
                <table>
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Device</th>
                            <th>Domain</th>
                            <th>Type</th>
                            <th>Response</th>
                            <th>DNS Server</th>
                            <th>Flags</th>
                        </tr>
                    </thead>
                    <tbody id="dns-tbody">
                        <tr><td colspan="7" class="empty-state">Loading...</td></tr>
                    </tbody>
                </table>
                <div class="pagination" id="dns-pagination"></div>
            </div>
        `;
    }

    const summaryData = await api('/dns/summary?hours=24');
    updateDnsSummary(summaryData.dns || {});
    fetchDnsQueries();
}

function updateDnsSummary(dns) {
    const el = (id) => document.getElementById(id);
    if (el('dns-total')) el('dns-total').textContent = formatNumber(dns.total_queries || 0);
    if (el('dns-plaintext')) el('dns-plaintext').textContent = formatNumber(dns.plaintext_count || 0);
    if (el('dns-external')) el('dns-external').textContent = formatNumber(dns.external_dns_count || 0);

    const domainsEl = document.getElementById('dns-top-domains');
    if (domainsEl && dns.top_domains) {
        if (dns.top_domains.length === 0) {
            domainsEl.innerHTML = '<div class="empty-state">No data</div>';
        } else {
            const max = dns.top_domains[0][1];
            domainsEl.innerHTML = dns.top_domains.slice(0, 15).map(([domain, count]) => `
                <div class="bar-item">
                    <div class="bar-label" title="${escapeHtml(domain)}">${escapeHtml(domain.length > 40 ? domain.slice(0, 38) + '..' : domain)}</div>
                    <div class="bar-track"><div class="bar-fill" style="width:${(count/max*100).toFixed(1)}%"></div></div>
                    <div class="bar-count">${formatNumber(count)}</div>
                </div>
            `).join('');
        }
    }

    const devicesEl = document.getElementById('dns-top-devices');
    if (devicesEl && dns.top_devices) {
        if (dns.top_devices.length === 0) {
            devicesEl.innerHTML = '<div class="empty-state">No data</div>';
        } else {
            const max = dns.top_devices[0][1];
            devicesEl.innerHTML = dns.top_devices.slice(0, 10).map(([mac, count]) => `
                <div class="bar-item">
                    <div class="bar-label"><code>${escapeHtml(mac)}</code></div>
                    <div class="bar-track"><div class="bar-fill accent" style="width:${(count/max*100).toFixed(1)}%"></div></div>
                    <div class="bar-count">${formatNumber(count)}</div>
                </div>
            `).join('');
        }
    }
}

async function fetchDnsQueries() {
    let url = `/dns/queries?page=${dnsPage}&per_page=${dnsPerPage}&hours=24`;
    if (dnsDomainFilter) url += `&domain=${encodeURIComponent(dnsDomainFilter)}`;
    if (dnsPlaintextOnly) url += '&plaintext_only=true';

    const data = await api(url);
    renderDnsTable(data);
}

function renderDnsTable(data) {
    const tbody = document.getElementById('dns-tbody');
    if (!tbody) return;

    const queries = data.queries || [];

    if (queries.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No DNS queries found</td></tr>';
        renderDnsPagination(data);
        return;
    }

    tbody.innerHTML = queries.map(q => {
        const time = new Date(q.timestamp).toLocaleTimeString();
        const flags = [];
        if (q.is_plaintext) flags.push('<span class="severity high">PLAIN</span>');
        if (q.is_external_dns) flags.push('<span class="severity medium">EXT</span>');
        return `
            <tr>
                <td>${time}</td>
                <td>${q.device_ip || q.device_mac || '--'}</td>
                <td title="${escapeHtml(q.query_name)}">${escapeHtml(q.query_name.length > 45 ? q.query_name.slice(0, 43) + '..' : q.query_name)}</td>
                <td>${q.query_type}</td>
                <td>${q.response_ips || q.response_code || '--'}</td>
                <td>${q.dns_server_ip || '--'}</td>
                <td>${flags.join(' ') || '--'}</td>
            </tr>
        `;
    }).join('');

    renderDnsPagination(data);
}

function renderDnsPagination(data) {
    const el = document.getElementById('dns-pagination');
    if (!el) return;

    const totalPages = Math.ceil((data.total || 0) / (data.per_page || 50));
    const pg = data.page || 1;

    el.innerHTML = `
        <span>Showing ${data.queries ? data.queries.length : 0} of ${data.total || 0} queries</span>
        <div class="pagination-controls">
            <button class="btn btn-sm" ${pg <= 1 ? 'disabled' : ''} onclick="dnsPage=${pg - 1}; fetchDnsQueries();">&laquo; Prev</button>
            <span style="padding: 0 8px;">Page ${pg} of ${totalPages || 1}</span>
            <button class="btn btn-sm" ${pg >= totalPages ? 'disabled' : ''} onclick="dnsPage=${pg + 1}; fetchDnsQueries();">Next &raquo;</button>
        </div>
    `;
}
