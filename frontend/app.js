const API_BASE = 'http://localhost:8085';
let currentTaskId = null;
let statusInterval = null;

// DOM Elements
const processListBody = document.getElementById('process-list-body');
const otherProcessListBody = document.getElementById('other-process-list-body');
const reportsListBody = document.getElementById('reports-list-body');
const procSearchInput = document.getElementById('proc-search');
const refreshProcsBtn = document.getElementById('refresh-procs');
const navItems = document.querySelectorAll('.nav-item');
const views = document.querySelectorAll('.view');
const chatStream = document.getElementById('chat-stream');
const keyFindingsBody = document.getElementById('key-findings-body');
const yaraFindingsBody = document.getElementById('yara-findings-body');
const carvedFilesBody = document.getElementById('carved-files-body');
const iocFindingsBody = document.getElementById('ioc-findings-body');
const progressBar = document.getElementById('progress-bar');
const currentStatusText = document.getElementById('current-status');

// Navigation Logic
navItems.forEach(item => {
    item.addEventListener('click', () => {
        const viewName = item.dataset.view;
        switchView(viewName);
        if (viewName === 'reports') fetchReports();
    });
});

function switchView(viewName) {
    navItems.forEach(nav => nav.classList.remove('active'));
    document.querySelector(`.nav-item[data-view="${viewName}"]`).classList.add('active');
    
    views.forEach(view => {
        view.classList.remove('active');
        if (view.id === `view-${viewName}`) {
            view.classList.add('active');
        }
    });
}

let allProcesses = [];

// Fetch Processes
async function fetchProcesses() {
    try {
        const response = await fetch(`${API_BASE}/processes`);
        const processes = await response.json();
        allProcesses = processes;
        renderProcesses();
    } catch (error) {
        showToast('Error fetching processes', 'danger');
    }
}

function renderProcesses() {
    processListBody.innerHTML = '';
    otherProcessListBody.innerHTML = '';
    const searchTerm = procSearchInput.value.toLowerCase();
    
    const filtered = allProcesses.filter(p => 
        p.name.toLowerCase().includes(searchTerm) || 
        p.pid.toString().includes(searchTerm)
    );

    const chatApps = ['chrome', 'brave', 'msedge', 'discord', 'slack', 'whatsapp', 'telegram', 'signal', 'qtox'];

    filtered.forEach(proc => {
        const memMB = proc.mem_rss ? (proc.mem_rss / 1024 / 1024).toFixed(1) + ' MB' : 'N/A';
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><strong>${proc.name}</strong></td>
            <td>${proc.pid}</td>
            <td>${memMB}</td>
            <td>${proc.username || 'System'}</td>
            <td>
                <button class="btn-primary" onclick="startAnalysis(${proc.pid})">
                    Analyze
                </button>
            </td>
        `;
        
        let isChat = chatApps.some(app => proc.name.toLowerCase().includes(app));
        if (isChat) {
            processListBody.appendChild(tr);
        } else {
            otherProcessListBody.appendChild(tr);
        }
    });
}

// Start Analysis
async function startAnalysis(pid) {
    try {
        const response = await fetch(`${API_BASE}/analyze/${pid}`, { method: 'POST' });
        const data = await response.json();
        currentTaskId = data.task_id;
        
        switchView('analysis');
        resetAnalysisView();
        startStatusPolling();
        showToast('Analysis started...', 'success');
    } catch (error) {
        showToast('Failed to start analysis', 'danger');
    }
}

function resetAnalysisView() {
    chatStream.innerHTML = '<div class="empty-state">Processing memory...</div>';
    keyFindingsBody.innerHTML = '';
    yaraFindingsBody.innerHTML = '';
    carvedFilesBody.innerHTML = '';
    iocFindingsBody.innerHTML = '';
    progressBar.style.width = '0%';
    currentStatusText.innerText = 'Initializing...';
}

function startStatusPolling() {
    if (statusInterval) clearInterval(statusInterval);
    
    statusInterval = setInterval(async () => {
        if (!currentTaskId) return;
        
        try {
            const response = await fetch(`${API_BASE}/status/${currentTaskId}`);
            const data = await response.json();
            
            updateUI(data);
            
            if (data.status === 'Complete') {
                clearInterval(statusInterval);
                fetchResults();
            } else if (data.status.startsWith('Failed') || data.status.startsWith('Error')) {
                clearInterval(statusInterval);
                showToast(data.status, 'danger');
            }
        } catch (error) {
            console.error('Polling error:', error);
        }
    }, 2000);
}

function updateUI(data) {
    currentStatusText.innerText = data.status;
    progressBar.style.width = `${data.progress}%`;
}

async function fetchResults() {
    try {
        const response = await fetch(`${API_BASE}/results/${currentTaskId}`);
        const results = await response.json();
        renderResults(results);
    } catch (error) {
        showToast('Error fetching results', 'danger');
    }
}

function renderResults(results) {
    // Render Chats
    chatStream.innerHTML = '';
    const messages = results.chats.messages;
    
    if (messages.length === 0) {
        chatStream.innerHTML = '<div class="empty-state">No readable strings found.</div>';
    } else {
        messages.forEach(msg => {
            const div = document.createElement('div');
            div.className = 'chat-message';
            div.innerHTML = `
                <div class="msg-text">${escapeHtml(msg.text)}</div>
                <div class="msg-meta">Score: ${msg.heuristic_score} | Recovered at: ${new Date().toLocaleTimeString()}</div>
            `;
            chatStream.appendChild(div);
        });
    }

    // Render Keys
    keyFindingsBody.innerHTML = '';
    results.keys.forEach(key => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><code>${key.hex.substring(0, 32)}...</code></td>
            <td><span class="key-badge">${key.type}</span></td>
            <td class="${key.entropy > 7.5 ? 'entropy-high' : ''}">${key.entropy}</td>
        `;
        keyFindingsBody.appendChild(tr);
    });

    // Render YARA Matches
    yaraFindingsBody.innerHTML = '';
    if (results.yara && results.yara.length > 0) {
        results.yara.forEach(rule => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><strong>${rule.rule}</strong></td>
                <td><span class="threat-badge">${rule.severity}</span></td>
                <td>${rule.description}</td>
            `;
            yaraFindingsBody.appendChild(tr);
        });
    } else {
        yaraFindingsBody.innerHTML = '<tr><td colspan="3" class="text-center">No threats detected</td></tr>';
    }

    // Render Carved Files
    carvedFilesBody.innerHTML = '';
    if (results.carved_files && results.carved_files.length > 0) {
        results.carved_files.forEach(file => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><strong>${file.type}</strong></td>
                <td><code>${file.offset}</code></td>
            `;
            carvedFilesBody.appendChild(tr);
        });
    } else {
        carvedFilesBody.innerHTML = '<tr><td colspan="2" class="text-center">No hidden files found</td></tr>';
    }

    // Render IOCs
    iocFindingsBody.innerHTML = '';
    if (results.iocs && results.iocs.length > 0) {
        results.iocs.forEach(ioc => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><span class="key-badge">${ioc.type}</span></td>
                <td style="word-break: break-all;">${ioc.value}</td>
            `;
            iocFindingsBody.appendChild(tr);
        });
    } else {
        iocFindingsBody.innerHTML = '<tr><td colspan="2" class="text-center">No network indicators found</td></tr>';
    }
}

function showToast(msg, type) {
    const toast = document.getElementById('notification-toast');
    toast.innerText = msg;
    toast.className = `toast show ${type}`;
    setTimeout(() => toast.className = 'toast', 3000);
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Initial Load
fetchProcesses();
refreshProcsBtn.addEventListener('click', fetchProcesses);
procSearchInput.addEventListener('input', renderProcesses);

// Reports Logic
async function fetchReports() {
    try {
        const response = await fetch(`${API_BASE}/reports`);
        const reports = await response.json();
        reportsListBody.innerHTML = '';
        reports.forEach(rep => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><strong>${rep.id}</strong></td>
                <td>${new Date(rep.created * 1000).toLocaleString()}</td>
                <td>
                    <button class="btn-primary" onclick="loadReport('${rep.id}')">View Artifacts</button>
                </td>
            `;
            reportsListBody.appendChild(tr);
        });
    } catch (error) {
        showToast('Error fetching reports', 'danger');
    }
}

async function loadReport(reportId) {
    try {
        currentTaskId = reportId;
        switchView('analysis');
        resetAnalysisView();
        currentStatusText.innerText = 'Loading saved artifact...';
        progressBar.style.width = '100%';
        
        const response = await fetch(`${API_BASE}/reports/${reportId}`);
        const results = await response.json();
        renderResults(results);
        currentStatusText.innerText = 'Artifact Loaded';
    } catch (error) {
        showToast('Error loading report', 'danger');
    }
}
