/**
 * BauduSync - Cloud Sync Frontend Application
 * UI inspired by baidu-netdisk-node
 */

const App = {
    // State
    connections: [],
    tasks: [],
    currentView: 'dashboard',
    editingTaskId: null,
    browserMode: null,
    browserPath: '/',
    browserRoot: 'sync',
    browserSelection: '/',
    browserTarget: null,   // 目录浏览器这次把结果写给哪个输入框
    decryptJob: null,      // 当前（或最近一个）离线解密任务
    decryptTimer: null,    // 解密进度轮询定时器
    poll115Timer: null,
    progressTimer: null,
    _prevTransfers: {},  // {transfer_id: {transferred, time}} for per-file speed
    // 仪表盘每秒整块重绘（container.innerHTML = ...）。如果重绘正好发生在
    // 手指按下和抬起之间，按钮元素被换掉，浏览器就不会派发 click —— 表现
    // 就是「点了没反应」。按住期间冻结重绘，抬起后下一次轮询再补上。
    _pointerHeld: false,
    _lastCardsHtml: null,
    _skipping: new Set(),   // `${taskId}:${transferId}`，已请求跳过、等取消生效

    // ---- Initialization ----
    init() {
        this.bindNav();
        this.loadAll();
        this.startProgressPolling();
        let holdTimer = null;
        document.addEventListener('pointerdown', () => {
            this._pointerHeld = true;
            // 兜底：指针在页面外抬起、右键菜单抢焦点等情况可能收不到
            // pointerup，5 秒后强制解冻，别让仪表盘永远定住。
            clearTimeout(holdTimer);
            holdTimer = setTimeout(() => { this._pointerHeld = false; }, 5000);
        }, true);
        ['pointerup', 'pointercancel'].forEach(ev => document.addEventListener(
            ev, () => {
                this._pointerHeld = false;
                clearTimeout(holdTimer);
            }, true));
        window.addEventListener('blur', () => { this._pointerHeld = false; });
        // Leaving the drawer open while rotating to landscape would cover the
        // page with a 250px-wide panel, so close it once a desktop width is back.
        window.addEventListener('resize', () => {
            if (window.innerWidth > 900) this.closeSidebar();
        });
    },

    bindNav() {
        document.querySelectorAll('.nav-item').forEach(item => {
            item.addEventListener('click', () => {
                this.switchView(item.dataset.view);
            });
        });

        document.querySelectorAll('input[name="schedule-type"]').forEach(radio => {
            radio.addEventListener('change', () => {
                const group = document.getElementById('schedule-interval-group');
                group.style.display = radio.value === 'scheduled' ? 'block' : 'none';
            });
        });
    },

    // ---- Mobile sidebar drawer ----
    toggleSidebar(force) {
        const sidebar = document.querySelector('.sidebar');
        const backdrop = document.getElementById('nav-backdrop');
        if (!sidebar) return;
        const open = (force === undefined)
            ? !sidebar.classList.contains('open') : !!force;
        sidebar.classList.toggle('open', open);
        if (backdrop) backdrop.classList.toggle('show', open);
        document.body.classList.toggle('nav-open', open);
    },

    closeSidebar() {
        this.toggleSidebar(false);
    },

    switchView(view) {
        this.currentView = view;
        // 切视图后容器可能被别处重写，缓存作废，保证下一次渲染一定落 DOM。
        this._lastCardsHtml = null;
        this._lastTasksHtml = null;
        this.closeSidebar();
        // Map sub-views to their parent nav item for active highlighting
        // (任务管理 is reached from 全局设置 → 同步设置, and is now the only
        // place where a task can be edited or deleted).
        const navMap = { logs: 'settings', tasks: 'settings' };
        const activeNav = navMap[view] || view;
        document.querySelectorAll('.nav-item').forEach(item => {
            item.classList.toggle('active', item.dataset.view === activeNav);
        });
        document.querySelectorAll('.view').forEach(v => {
            v.classList.toggle('active', v.id === `view-${view}`);
        });

        if (view === 'dashboard') this.loadDashboard();
        if (view === 'cloud-files') this.loadCloudFilesView();
        if (view === 'downloads') this.loadDownloads();
        if (view === 'decrypt') this.loadDecryptView();
        if (view === 'tasks') this.loadTasks();
        if (view === 'logs') this.loadLogs();
        if (view === 'settings') this.loadSettingsView();
        if (view === 'about') this.loadAboutView();
    },

    // ---- API Helpers ----
    async api(method, path, body = null) {
        const opts = { method, headers: {} };
        if (body) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        const resp = await fetch(path, opts);
        if (!resp.ok) {
            let msg = `HTTP ${resp.status}`;
            try {
                const err = await resp.json();
                msg = err.detail || err.message || msg;
            } catch (e) {}
            throw new Error(msg);
        }
        const text = await resp.text();
        return text ? JSON.parse(text) : {};
    },

    toast(msg, type = 'info') {
        const container = document.getElementById('toast-container');
        const el = document.createElement('div');
        el.className = `toast ${type}`;
        el.textContent = msg;
        container.appendChild(el);
        setTimeout(() => el.remove(), 4000);
    },

    formatSize(bytes) {
        if (!bytes) return '0 B';
        if (bytes < 1024) return bytes + ' B';
        if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
        if (bytes < 1073741824) return (bytes / 1048576).toFixed(1) + ' MB';
        return (bytes / 1073741824).toFixed(2) + ' GB';
    },

    formatTime(ts) {
        if (!ts) return '-';
        const d = new Date(ts * 1000);
        return d.toLocaleString('zh-CN');
    },

    formatSpeed(bps) {
        if (!bps || bps < 1) return '0 B/s';
        if (bps < 1024) return bps.toFixed(0) + ' B/s';
        if (bps < 1048576) return (bps / 1024).toFixed(1) + ' KB/s';
        if (bps < 1073741824) return (bps / 1048576).toFixed(1) + ' MB/s';
        return (bps / 1073741824).toFixed(2) + ' GB/s';
    },

    basename(path) {
        if (!path) return '';
        const parts = path.replace(/\\/g, '/').split('/');
        return parts[parts.length - 1] || '';
    },

    escape(str) {
        if (!str) return '';
        const div = document.createElement('div');
        div.textContent = String(str);
        return div.innerHTML;
    },

    // For values embedded in a single-quoted inline handler: escape() does not
    // touch quotes, and a file name with an apostrophe would break the call.
    escapeAttr(str) {
        return String(str == null ? '' : str)
            .replace(/\\/g, '\\\\')
            .replace(/'/g, "\\'")
            .replace(/"/g, '&quot;')
            .replace(/[\r\n]/g, ' ');
    },

    // ---- Dashboard ----
    async loadDashboard() {
        await this.loadTasks();
        const tasks = this.tasks;

        // Render sync cards
        const container = document.getElementById('sync-cards');
        if (tasks.length === 0) {
            const emptyHtml = `
                <div class="empty-state" style="padding:64px 20px;">
                    <div style="font-size:48px;margin-bottom:12px;opacity:0.3;">📂</div>
                    <div>暂无同步任务</div>
                    <button class="btn-add" style="margin-top:16px;" onclick="app.openCreateTaskDialog()">
                        <span style="font-size:18px;font-weight:300;line-height:1;margin-right:2px">+</span>
                        新建任务
                    </button>
                </div>`;
            if (this._lastCardsHtml !== emptyHtml) {
                container.innerHTML = emptyHtml;
                this._lastCardsHtml = emptyHtml;
            }
        } else {
            const html = tasks.map(t => this.renderSyncCard(t)).join('');
            // 只在 HTML 真的变了才写 DOM：暂停/完成后卡片是静态的，每秒重
            // 绘一次没有任何收益，还会把正在进行的选择、滚动位置和点击全
            // 部打掉。按住鼠标/手指期间也跳过，保证 click 能落到原元素上。
            if (html !== this._lastCardsHtml && !this._pointerHeld) {
                container.innerHTML = html;
                this._lastCardsHtml = html;
            }
        }

        // Disk usage + build version + the traffic strip. All cheap, and firing
        // them together keeps the 1s poll at a single round trip.
        const [infoRes] = await Promise.allSettled([
            this.api('GET', '/api/system/info'),
            this.refreshTraffic(),
        ]);
        if (infoRes.status === 'fulfilled') {
            const info = infoRes.value;
            const disk = info.disk;
            document.getElementById('disk-usage-text').textContent =
                `${this.formatSize(disk.used)} / ${this.formatSize(disk.total)}`;
            document.getElementById('disk-bar-fill').style.width = disk.usage_percent + '%';
            const verEl = document.getElementById('sidebar-version');
            if (verEl && info.version) verEl.textContent = info.version;
        }
    },

    // ---- Traffic strip (real-time speeds + cumulative usage) ----
    /** Split "12.3 MB/s" into value and unit so they can be styled apart. */
    _splitUnit(text) {
        const i = String(text).lastIndexOf(' ');
        return i < 0 ? [String(text), ''] : [text.slice(0, i), text.slice(i + 1)];
    },

    _renderMetric(id, text) {
        const el = document.getElementById(id);
        if (!el) return;
        const [val, unit] = this._splitUnit(text);
        el.innerHTML = `<span class="stat-val">${this.escape(val)}</span>` +
            (unit ? `<span class="stat-unit">${this.escape(unit)}</span>` : '');
    },

    async refreshTraffic() {
        try {
            const t = await this.api('GET', '/api/system/traffic');
            this._renderMetric('stat-up-speed', this.formatSpeed(t.upload_speed || 0));
            this._renderMetric('stat-down-speed', this.formatSpeed(t.download_speed || 0));

            // 主数字用「实际发送」：传输回调按 64 KB 累加，失败重试和被放弃
            // 的上传都算在里面，所以差额就是白传。没有任务时它一个字节都
            // 不动 —— 开页面、刷新都不会让它自己涨。
            const mainVal = t.sent_total != null ? t.sent_total : (t.total || 0);
            this._renderMetric('stat-traffic', this.formatSize(mainVal));

            const label = document.getElementById('stat-traffic-label');
            if (label) {
                const text = '流量消耗';
                if (label.textContent !== text) label.textContent = text;
                label.title = `上行 ${this.formatSize(t.sent_upload_total || 0)}`
                    + ` / 下行 ${this.formatSize(t.sent_download_total || 0)}\n`
                    + `其中有效传输 ${this.formatSize(t.total || 0)}\n`
                    + `其中白传 ${this.formatSize(t.wasted_total || 0)}`
                    + `（失败重试、放弃的上传）\n`
                    + `容器网卡总计 ${this.formatSize(t.wire_total || 0)}（含界面轮询，仅参考）`;
            }
        } catch (e) {
            // The strip is informational — never let it break the dashboard.
        }
    },

    async clearTrafficStats() {
        if (!confirm('清空累计流量统计？实时速度显示不受影响。')) return;
        try {
            await this.api('POST', '/api/system/traffic/reset');
            await this.refreshTraffic();
            this.toast('流量统计已清空', 'success');
        } catch (e) {
            this.toast('清空失败: ' + e.message, 'error');
        }
    },

    renderSyncCard(task) {
        const dirMap = {
            bidirectional: { badge: 'badge-both', text: '⇅ 双向', arrow: 'both' },
            upload_only: { badge: 'badge-up', text: '↑ 上传', arrow: 'upload' },
            download_only: { badge: 'badge-down', text: '↓ 下载', arrow: 'download' }
        };
        const schedMap = {
            realtime: { badge: 'badge-realtime', text: '实时' },
            scheduled: { badge: 'badge-scheduled', text: '定时' },
            manual: { badge: 'badge-manual', text: '手动' }
        };
        const dir = dirMap[task.sync_mode] || dirMap.bidirectional;
        const sched = schedMap[task.schedule_type] || schedMap.manual;

        const isActive = task.is_running;
        const dotClass = isActive ? 'active' : (task.status === 'error' ? 'error' :
                          task.status === 'success' ? 'success' : 'idle');

        // Current runtime state label (separate from schedule_type)
        let stateBadge = '';
        if (isActive) {
            stateBadge = `<span class="badge badge-state-running">● 同步中</span>`;
        } else if (task.status === 'paused') {
            stateBadge = `<span class="badge badge-state-paused">⏸ 暂停中</span>`;
        } else if (task.schedule_type === 'manual') {
            stateBadge = `<span class="badge badge-state-waiting">○ 等待中</span>`;
        } else {
            stateBadge = `<span class="badge badge-state-idle">○ 空闲</span>`;
        }

        // Arrow SVG
        // Sizes live in CSS (.path-arrow svg) so the mobile breakpoint can
        // shrink them without fighting inline styles.
        const arrowSvg = {
            upload: `<svg class="arrow-1" viewBox="0 0 20 12" fill="none"><path d="M1 6H18M18 6L13 1M18 6L13 11" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
            download: `<svg class="arrow-1" viewBox="0 0 20 12" fill="none"><path d="M19 6H2M2 6L7 1M2 6L7 11" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
            both: `<svg class="arrow-2" viewBox="0 0 24 12" fill="none"><path d="M1 6H22M22 6L17 1M22 6L17 11M1 6L6 1M1 6L6 11" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>`
        };

        // Progress info
        const p = task.progress || {};
        const totalFiles = p.total_files || 0;
        const processedFiles = p.processed_files || 0;
        const failedFiles = p.failed_files || 0;
        const skippedFiles = p.skipped_files || 0;
        const noopFiles = p.noop_files || 0;
        // Completed = synced + failed + skipped. The backend sends this (and
        // the percentage) directly; deriving it here from processed_files
        // alone is what produced "0/83 · 100%". Clamp it to the denominator so
        // a stale/legacy payload can never render "63/9".
        const rawCompleted = (p.completed_files !== undefined && p.completed_files !== null)
            ? p.completed_files
            : (processedFiles + skippedFiles + failedFiles);
        const completedFiles = totalFiles > 0
            ? Math.min(rawCompleted, totalFiles) : rawCompleted;
        const overallPct = (p.percent !== undefined && p.percent !== null)
            ? p.percent
            : (totalFiles > 0
                ? Math.min(100, Math.round(completedFiles / totalFiles * 100)) : 0);
        const phase = p.phase || '';

        // Active transfers
        const transfers = p.active_transfers || [];
        // 已经不在列表里的「取消中」标记要及时清掉，否则 transfer_id 复用
        // 时会把下一个文件误标成正在取消。
        const liveIds = new Set(transfers.map(t => `${task.id}:${t.transfer_id}`));
        for (const k of [...this._skipping]) {
            if (k.startsWith(`${task.id}:`) && !liveIds.has(k)) this._skipping.delete(k);
        }

        let transfersHtml = '';
        if (isActive && transfers.length > 0) {
            transfersHtml = transfers.map(t => {
                const pct = t.file_size > 0 ? Math.round(t.transferred / t.file_size * 100) : 0;
                const actionIcon = t.action === 'upload' ? '⬆' : '⬇';
                const actionName = t.action === 'upload' ? '上传' : '下载';
                const progressClass = t.action === 'upload' ? 'progress-fill-upload' : 'progress-fill-download';
                const dirTagClass = t.action === 'upload' ? 'dir-tag-up' : 'dir-tag-down';

                // Per-file speed is now computed server-side in the API
                // endpoint (see _transfers_with_speed in app/api/tasks.py),
                // which is far more accurate than computing on the frontend
                // because the server can sample at any moment and the
                // backend already tracks transferred bytes atomically.
                const fileSpeed = t.speed || 0;
                // 分片都发完了、正在等云端合并：字节已经是 100%，速度也是 0，
                // 这时候还写「上传中」会让人以为程序卡死。百度限流时这一步
                // 能被吊到超时，所以必须把真实状态说出来。
                const finalizing = t.phase === 'finalizing';
                // 最后一片发出去了但回执还没回来：字节数停在 97% 左右（单分片
                // 文件则是 100%）。这一段在 5G 抖动时能拖 40 秒，必须和「正在
                // 合并」分开说，否则用户只看到进度不动。
                const lastAck = t.phase === 'last_ack';
                // 分片失败正在退避重试：字节数已经退回去了，进度条会往回跳。
                // 不说明白就像「卡住 + 进度倒退」，所以单独一个状态。
                const retrying = t.phase === 'retrying';
                const isUpload = t.action !== 'download';
                // 已经点过「跳过」、正在等后端断流：立刻给出反馈，别让按钮
                // 看起来没反应（真正断流要等到下一次请求被取消）。
                const skipping = this._skipping.has(`${task.id}:${t.transfer_id}`);
                // 等待时长：从第一次看到 finalizing / last_ack 开始算，让这段
                // 时间有个心跳。同一个 transfer_id 在一次运行内唯一，但跨运行
                // 会重复，所以 key 里带上 task 和路径。
                let waited = 0;
                if (finalizing || lastAck) {
                    const tkey = `${task.id}:${t.transfer_id}:${t.file_path}`;
                    const prev = this._prevTransfers[tkey];
                    if (!prev || !prev.finalizingSince) {
                        this._prevTransfers[tkey] = { finalizingSince: Date.now() };
                    } else {
                        waited = Math.max(0, Math.round((Date.now() - prev.finalizingSince) / 1000));
                    }
                }
                const statusText = skipping
                    ? '取消中…'
                    : (retrying
                        ? '网络抖动 · 等待重试'
                        : (lastAck
                            ? '确认最后一片'
                            : (finalizing
                                ? (isUpload ? '等待云端确认' : '收尾中')
                                : `${actionName}中`)));
                const sizeText = skipping
                    ? `${this.formatSize(t.file_size)} · 已断开连接`
                    : (retrying
                        ? `${this.formatSize(t.transferred)} / `
                          + `${this.formatSize(t.file_size)} · 分片重传中`
                        : (lastAck
                            ? `${this.formatSize(t.transferred)} / `
                              + `${this.formatSize(t.file_size)} · 等回执`
                              + (waited > 0 ? ` · ${waited}s` : '')
                            : (finalizing
                                ? `${this.formatSize(t.file_size)} · `
                                  + (isUpload ? '分片已发完' : '数据已收完')
                                  + (waited > 0 ? ` · ${waited}s` : '')
                                : `${this.formatSize(t.transferred)} / ${this.formatSize(t.file_size)}`)));

                return `
                    <div class="transfer-widget">
                        <div class="transfer-top">
                            <div class="transfer-file-info">
                                <div class="transfer-file-icon">${actionIcon}</div>
                                <div class="transfer-filename">${this.escape(this.basename(t.file_path))}</div>
                            </div>
                            <button class="transfer-cancel-btn" title="跳过此文件（可在传输记录里重试）" ${skipping ? 'disabled' : ''} onclick="app.skipFile(${task.id}, ${t.transfer_id}, '${this.escapeAttr(t.file_path || '')}', '${t.action || ''}', ${t.file_size || 0})">
                                <svg viewBox="0 0 24 24" width="12" height="12"><path fill="currentColor" d="M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/></svg>
                            </button>
                        </div>
                        <div class="progress-bar">
                            <div class="progress-fill ${progressClass}" style="width:${pct}%"></div>
                        </div>
                        <div class="transfer-bottom">
                            <div class="transfer-status">
                                <div class="loader" style="width:12px;height:12px;"></div>
                                <span class="transfer-status-text">${statusText}</span>
                                <span class="transfer-size">${sizeText}</span>
                            </div>
                            <div class="transfer-right-info">
                                <span class="transfer-speed">${(finalizing || retrying || skipping) ? '—' : this.formatSpeed(fileSpeed)}</span>
                                <span class="dir-tag ${dirTagClass}">${skipping ? '取消' : (retrying ? '重试' : (lastAck ? '回执' : (finalizing ? (isUpload ? '合并' : '校验') : actionName)))}</span>
                            </div>
                        </div>
                    </div>`;
            }).join('');
            // Clean up stale entries (keys are `task:transfer:path`, see above)
            const activeKeys = new Set(transfers.map(
                t => `${task.id}:${t.transfer_id}:${t.file_path}`));
            for (const k of Object.keys(this._prevTransfers)) {
                if (!activeKeys.has(k)) delete this._prevTransfers[k];
            }
        } else if (isActive) {
            transfersHtml = `<div class="empty-hint">${phase === 'scanning' ? '扫描文件中...' : '处理中...'}</div>`;
        } else if (task.status === 'error') {
            transfersHtml = `<div class="empty-hint" style="color:var(--color-error)">
                ${task.last_error ? this.escape(task.last_error) : '同步出错'}</div>`;
        } else {
            transfersHtml = `<div class="empty-hint">无任务</div>`;
        }

        // Overall progress footer
        let progressFooter = '';
        if (isActive) {
            let label;
            if (totalFiles > 0) {
                label = `${completedFiles}/${totalFiles} · ${overallPct}%`;
                if (noopFiles > 0) label += ` · 无变化 ${noopFiles}`;
                if (failedFiles > 0) label += ` · 失败 ${failedFiles}`;
            } else if (phase === 'scanning') {
                label = '扫描文件中…';
            } else if (noopFiles > 0) {
                label = `${noopFiles} 个文件无变化`;
            } else {
                label = '检查中…';
            }
            progressFooter = `
                <div class="overall-progress">
                    <div class="overall-progress-bar">
                        <div class="overall-progress-fill" style="width:${overallPct}%"></div>
                    </div>
                    <span class="overall-progress-text">${label}</span>
                </div>`;
        } else if (task.status !== 'error' && task.last_sync_at) {
            progressFooter = `
                <div class="overall-progress">
                    <div class="overall-progress-bar">
                        <div class="overall-progress-fill" style="width:100%"></div>
                    </div>
                    <span class="overall-progress-text">已完成 ${this.formatTime(task.last_sync_at)}</span>
                </div>`;
        }

        return `
            <div class="sync-card">
                <div class="sync-card-hd">
                    <div class="sync-card-hd-info">
                        <span class="sync-status-dot ${dotClass}"></span>
                        <span class="sync-card-name">${this.escape(task.name)}</span>
                        <span class="badge ${dir.badge}">${dir.text}</span>
                        <span class="badge ${sched.badge}">${sched.text}</span>
                        ${stateBadge}
                        ${task.last_error && !isActive ? `<span class="badge badge-error">错误</span>` : ''}
                    </div>
                    <div class="sync-card-hd-actions">
                        ${isActive
                            ? `<button class="card-icon-btn card-icon-btn-pause" title="暂停" onclick="app.pauseTask(${task.id})">
                                <svg viewBox="0 0 24 24" width="14" height="14"><path fill="currentColor" d="M6 4h4v16H6V4zm8 0h4v16h-4V4z"/></svg>
                               </button>`
                            : (task.status === 'paused'
                                ? `<button class="card-icon-btn card-icon-btn-resume" title="恢复" onclick="app.resumeTask(${task.id})">
                                    <svg viewBox="0 0 24 24" width="14" height="14"><path fill="currentColor" d="M8 5v14l11-7z"/></svg>
                                   </button>`
                                : `<button class="card-icon-btn" title="暂停" onclick="app.pauseTask(${task.id})">
                                    <svg viewBox="0 0 24 24" width="14" height="14"><path fill="currentColor" d="M6 4h4v16H6V4zm8 0h4v16h-4V4z"/></svg>
                                   </button>`)
                        }
                        <button class="card-icon-btn card-icon-btn-sync" title="立即同步" onclick="app.syncNow(${task.id})" ${isActive ? 'disabled' : ''}>
                            <svg viewBox="0 0 24 24" width="14" height="14"><path fill="currentColor" d="M12 4V1L8 5l4 4V6c3.31 0 6 2.69 6 6 0 1.01-.25 1.97-.7 2.8l1.46 1.46C19.54 15.03 20 13.57 20 12c0-4.42-3.58-8-8-8zm0 14c-3.31 0-6-2.69-6-6 0-1.01.25-1.97.7-2.8L5.24 7.74C4.46 8.97 4 10.43 4 12c0 4.42 3.58 8 8 8v3l4-4-4-4v3z"/></svg>
                        </button>
                        <button class="card-icon-btn card-icon-btn-edit" title="编辑任务" onclick="app.editTask(${task.id})">
                            <svg viewBox="0 0 24 24" width="14" height="14"><path fill="currentColor" d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04a1 1 0 0 0 0-1.41l-2.34-2.34a1 1 0 0 0-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z"/></svg>
                        </button>
                    </div>
                </div>
                <div class="sync-card-body">
                    <div class="paths-box">
                        <div class="path-row">
                            <span class="path-icon">💻</span>
                            <span class="path-text">${this.escape(task.local_path || '/')}</span>
                        </div>
                        <div class="path-arrow path-arrow-${dir.arrow}">${arrowSvg[dir.arrow]}</div>
                        <div class="path-row">
                            <span class="path-icon">☁️</span>
                            <span class="path-text">${this.escape(task.connection_name || '')}: ${this.escape(task.remote_path || '/')}</span>
                        </div>
                    </div>
                    ${transfersHtml}
                    ${progressFooter}
                </div>
            </div>`;
    },

    // ---- Connections ----
    async loadConnections() {
        try {
            const data = await this.api('GET', '/api/connections');
            this.connections = data.connections || [];
        } catch (e) {
            this.toast('加载连接失败: ' + e.message, 'error');
            return;
        }
        const container = document.getElementById('settings-connections-list')
            || document.getElementById('connections-list');
        if (!container) return;
        this.renderConnections(container);
    },

    renderConnections(container) {
        if (this.connections.length === 0) {
            container.innerHTML = '<div class="empty-state">暂无连接，点击"添加连接"开始</div>';
            return;
        }

        const typeIcons = { baidu: '📦', '115': '💾' };
        const typeNames = { baidu: '百度网盘', '115': '115 网盘' };

        container.innerHTML = this.connections.map(c => {
            const isBaidu = c.type === 'baidu';
            const expired = !!c.token_expired;
            const expiresText = c.token_expires_at
                ? `令牌有效期至 ${this.formatTime(c.token_expires_at)}`
                : '';
            const tokenLine = isBaidu
                ? (expired
                    ? `<div style="font-size:12px;color:var(--color-error);margin-top:6px">⚠️ 令牌已过期，同步会失败，请刷新或重新授权</div>`
                    : (expiresText
                        ? `<div style="font-size:12px;color:var(--text-muted);margin-top:6px">${expiresText}</div>`
                        : ''))
                : '';
            const refreshBtn = isBaidu
                ? `<button class="btn btn-secondary btn-sm" onclick="app.refreshConnectionToken(${c.id})">刷新令牌</button>`
                : '';
            const reauthBtn = isBaidu
                ? `<button class="btn btn-secondary btn-sm" onclick="app.openReauthDialog(${c.id})">重新授权</button>`
                : `<button class="btn btn-secondary btn-sm" onclick="app.openReauthDialog(${c.id})">更新 Cookie</button>`;
            return `
            <div class="conn-card">
                <div class="conn-card-header">
                    <div class="conn-card-icon">${typeIcons[c.type] || '☁️'}</div>
                    <div>
                        <div class="conn-card-name">${this.escape(c.name)}</div>
                        <div class="conn-card-type">${typeNames[c.type] || c.type}</div>
                    </div>
                </div>
                <div class="conn-card-status">
                    <span class="badge ${c.status === 'connected' ? 'badge-realtime' : 'badge-error'}">
                        ${c.status === 'connected' ? '● 已连接' : '● 未连接'}
                    </span>
                    ${expired ? '<span class="badge badge-error" style="margin-left:6px">令牌过期</span>' : ''}
                </div>
                ${tokenLine}
                <div style="font-size:12px;color:var(--text-muted);margin-top:8px">
                    创建于 ${this.formatTime(c.created_at)}
                </div>
                <div class="conn-card-actions">
                    <button class="btn btn-secondary btn-sm" onclick="app.testConnection(${c.id})">测试</button>
                    ${refreshBtn}
                    ${reauthBtn}
                    <button class="btn btn-secondary btn-sm" onclick="app.browseRemote(${c.id})">浏览</button>
                    <button class="btn btn-danger btn-sm" onclick="app.deleteConnection(${c.id})">删除</button>
                </div>
            </div>`;
        }).join('');
    },

    openAddConnectionDialog() {
        this.openModal('modal-connection');
        document.getElementById('conn-form-baidu').style.display = 'none';
        document.getElementById('conn-form-115').style.display = 'none';
    },

    selectConnType(type) {
        document.getElementById('conn-form-baidu').style.display = type === 'baidu' ? 'block' : 'none';
        document.getElementById('conn-form-115').style.display = type === '115' ? 'block' : 'none';
        if (type === 'baidu') this.loadBaiduAppConfig();
    },

    async loadBaiduAppConfig() {
        try {
            const config = await this.api('GET', '/api/connections/baidu/app-config');
            const statusEl = document.getElementById('baidu-app-config-status');
            const loginBtn = document.getElementById('baidu-login-btn');
            loginBtn.disabled = false;
            loginBtn.style.opacity = '1';
            if (config.using_builtin) {
                statusEl.innerHTML = '<span style="color:var(--color-success)">✓ 使用内置应用凭据，无需配置</span>';
            } else if (config.app_key_configured) {
                statusEl.innerHTML = '<span style="color:var(--color-success)">✓ 已配置自定义应用</span>';
                if (config.app_key) document.getElementById('baidu-app-key').value = config.app_key;
            }
        } catch (e) {}
    },

    async saveBaiduAppConfig() {
        const appKey = document.getElementById('baidu-app-key').value.trim();
        const appSecret = document.getElementById('baidu-app-secret').value.trim();
        if (!appKey) { this.toast('请填写 App Key', 'warning'); return; }
        try {
            await this.api('POST', '/api/connections/baidu/app-config', { app_key: appKey, app_secret: appSecret });
            this.toast('应用配置已保存', 'success');
            this.loadBaiduAppConfig();
        } catch (e) { this.toast('保存失败: ' + e.message, 'error'); }
    },

    async baiduGetAuthCode() {
        try {
            const resp = await this.api('GET', '/api/connections/baidu/oauth-tool');
            window.open(resp.url, '_blank');
            this.toast('已打开百度授权页面，请在授权后复制授权码', 'info');
        } catch (e) { this.toast('获取授权链接失败: ' + e.message, 'error'); }
    },

    async baiduConnectWithCode() {
        const name = document.getElementById('baidu-conn-name').value.trim() || '我的百度网盘';
        const authCode = document.getElementById('baidu-auth-code-input').value.trim();
        if (!authCode) { this.toast('请粘贴授权码', 'warning'); return; }
        const statusEl = document.getElementById('baidu-oauth-status');
        statusEl.style.display = 'block';
        statusEl.className = 'baidu-oauth-status baidu-oauth-pending';
        statusEl.innerHTML = '<span class="oauth-spinner"></span> 正在验证授权码并连接...';
        try {
            const result = await this.api('POST', '/api/connections/baidu/code', { name, code: authCode });
            statusEl.className = 'baidu-oauth-status baidu-oauth-success';
            statusEl.innerHTML = `✅ 百度网盘「${result.name || name}」连接成功！`;
            this.toast('百度网盘连接成功', 'success');
            setTimeout(() => { this.closeModal('modal-connection'); this.loadConnections(); }, 1500);
        } catch (e) {
            statusEl.className = 'baidu-oauth-status baidu-oauth-error';
            statusEl.innerHTML = '❌ ' + e.message;
            this.toast('连接失败: ' + e.message, 'error');
        }
    },

    async createBaiduTokenConn() {
        const name = document.getElementById('baidu-conn-name').value.trim();
        const accessToken = document.getElementById('baidu-access-token').value.trim();
        const refreshToken = document.getElementById('baidu-refresh-token').value.trim();
        if (!name || !accessToken) { this.toast('请填写连接名称和 Access Token', 'warning'); return; }
        try {
            await this.api('POST', '/api/connections/baidu/token', { name, access_token: accessToken, refresh_token: refreshToken });
            this.toast('百度网盘连接成功', 'success');
            this.closeModal('modal-connection');
            this.loadConnections();
        } catch (e) { this.toast('连接失败: ' + e.message, 'error'); }
    },

    // ---- 115 QR Login ----
    async start115QRLogin() {
        const statusEl = document.getElementById('115-qr-status');
        const imageEl = document.getElementById('115-qr-image');
        imageEl.innerHTML = '<div style="color:var(--text-secondary)">加载中...</div>';
        statusEl.textContent = '';
        try {
            const tokenData = await this.api('GET', '/api/connections/115/qr-token');
            const imgResp = await fetch(`/api/connections/115/qr-image?token=${encodeURIComponent(tokenData.token)}`);
            const imgData = await imgResp.json();
            imageEl.innerHTML = `<img src="${imgData.image}" alt="QR Code">`;
            statusEl.textContent = '请使用 115 手机 App 扫描二维码';
            this.poll115(tokenData);
        } catch (e) {
            imageEl.innerHTML = '<div style="color:var(--color-error)">获取二维码失败</div>';
            this.toast('获取二维码失败: ' + e.message, 'error');
        }
    },

    poll115(tokenData) {
        if (this.poll115Timer) clearInterval(this.poll115Timer);
        const statusEl = document.getElementById('115-qr-status');
        const nameInput = document.getElementById('115-conn-name');
        this.poll115Timer = setInterval(async () => {
            try {
                const result = await this.api('POST', '/api/connections/115/qr-poll', {
                    uid: tokenData.uid, token: tokenData.token, sign: tokenData.sign, time: tokenData.time,
                });
                if (result.status === 2) {
                    clearInterval(this.poll115Timer);
                    this.poll115Timer = null;
                    statusEl.innerHTML = '<span style="color:var(--color-success)">✓ 登录成功！</span>';
                    if (!nameInput.value) nameInput.value = '我的115网盘';
                    const name = nameInput.value.trim();
                    if (name) {
                        try {
                            await this.api('POST', '/api/connections/115/cookies', { name, cookies: result.cookies });
                            this.toast('115 网盘连接成功', 'success');
                            this.closeModal('modal-connection');
                            this.loadConnections();
                        } catch (e) { this.toast('创建连接失败: ' + e.message, 'error'); }
                    }
                } else if (result.status === 1) {
                    statusEl.textContent = '已扫描，请在手机上确认';
                } else if (result.status === -2) {
                    clearInterval(this.poll115Timer);
                    this.poll115Timer = null;
                    statusEl.innerHTML = '<span style="color:var(--color-error)">二维码已过期，请重新获取</span>';
                }
            } catch (e) {}
        }, 2000);
    },

    async create115CookieConn() {
        const name = document.getElementById('115-conn-name').value.trim();
        const uid = document.getElementById('115-cookie-uid').value.trim();
        const cid = document.getElementById('115-cookie-cid').value.trim();
        const seid = document.getElementById('115-cookie-seid').value.trim();
        if (!name || !uid) { this.toast('请填写连接名称和 UID', 'warning'); return; }
        try {
            await this.api('POST', '/api/connections/115/cookies', { name, cookies: { UID: uid, CID: cid, SEID: seid } });
            this.toast('115 网盘连接成功', 'success');
            this.closeModal('modal-connection');
            this.loadConnections();
        } catch (e) { this.toast('连接失败: ' + e.message, 'error'); }
    },

    async testConnection(id) {
        try {
            const result = await this.api('POST', `/api/connections/${id}/test`);
            this.toast(result.connected ? '连接成功' : '连接失败', result.connected ? 'success' : 'error');
            this.loadConnections();
        } catch (e) { this.toast('测试失败: ' + e.message, 'error'); }
    },

    // ---- Token maintenance ----
    async refreshConnectionToken(id) {
        const conn = this.connections.find(c => c.id === id);
        const name = conn ? conn.name : '';
        this.toast('正在刷新令牌…', 'info');
        try {
            const r = await this.api('POST', `/api/connections/${id}/refresh`);
            const when = r.expires_at ? this.formatTime(r.expires_at) : '';
            this.toast(`「${name}」令牌已刷新${when ? '，有效期至 ' + when : ''}`, 'success');
        } catch (e) {
            this.toast('刷新失败: ' + e.message + '（可点"重新授权"）', 'error');
        }
        this.loadConnections();
    },

    async openReauthDialog(id) {
        const conn = this.connections.find(c => c.id === id);
        if (!conn) return;
        this._reauthConn = conn;
        document.getElementById('reauth-title').textContent =
            conn.type === 'baidu' ? `重新授权：${conn.name}` : `更新 Cookie：${conn.name}`;
        const body = document.getElementById('reauth-body');

        if (conn.type === 'baidu') {
            let urls = { authorize_url: '', oauth_tool_url: '' };
            try { urls = await this.api('GET', `/api/connections/${id}/auth-url`); } catch (e) {}
            const stateText = conn.token_expired
                ? '<span style="color:var(--color-error)">已过期</span>'
                : (conn.token_expires_at ? '有效期至 ' + this.formatTime(conn.token_expires_at) : '有效期未知');
            body.innerHTML = `
                <div style="font-size:13px;color:var(--text-secondary);margin-bottom:12px;">
                    当前令牌：${stateText}${conn.has_refresh_token ? '' : '（无 refresh_token，只能重新授权）'}
                </div>
                <div style="background:var(--accent-light);border:1px solid rgba(79,110,247,0.2);border-radius:var(--radius-md);padding:16px;margin-bottom:12px;">
                    <div style="font-weight:600;margin-bottom:8px;">方式一：授权码（推荐）</div>
                    <p style="font-size:13px;color:var(--text-secondary);line-height:1.7;margin-bottom:10px;">
                        1. 点下面按钮，在百度登录并授权<br>
                        2. 页面会显示一串授权码（code），复制它<br>
                        3. 粘贴到输入框，点"确认更新"
                    </p>
                    <button class="btn btn-primary" onclick="window.open('${urls.authorize_url || urls.oauth_tool_url}', '_blank')">
                        打开百度授权页面
                    </button>
                    <div class="form-group" style="margin-top:12px;margin-bottom:0;">
                        <label>授权码 (code)</label>
                        <input type="text" id="reauth-code" class="input" placeholder="在此粘贴授权码"
                               style="font-family:monospace;font-size:13px;">
                    </div>
                </div>
                <details>
                    <summary style="cursor:pointer;font-size:13px;color:var(--text-secondary);">方式二：直接粘贴 refresh_token</summary>
                    <div class="form-group" style="margin-top:10px;">
                        <input type="text" id="reauth-refresh-token" class="input" placeholder="refresh_token"
                               style="font-family:monospace;font-size:13px;">
                    </div>
                    <p style="font-size:12px;color:var(--text-muted);margin:0;">
                        refresh_token 可从
                        <a href="${urls.oauth_tool_url}" target="_blank" style="color:var(--accent)">AList OAuth 工具页</a>
                        获取。
                    </p>
                </details>
                <p style="font-size:12px;color:var(--text-muted);margin-top:12px;">
                    重新授权只替换凭据，连接 ID、同步任务和增量状态都不受影响。
                </p>`;
        } else {
            body.innerHTML = `
                <p style="font-size:13px;color:var(--text-secondary);line-height:1.7;margin-bottom:12px;">
                    在浏览器登录 <b>115 网盘</b> → 按 F12 → Application → Cookies，
                    复制 <code>UID</code> / <code>CID</code> / <code>SEID</code> 三个值填入下方。
                </p>
                <div class="form-group"><label>UID</label>
                    <input type="text" id="reauth-uid" class="input" style="font-family:monospace"></div>
                <div class="form-group"><label>CID</label>
                    <input type="text" id="reauth-cid" class="input" style="font-family:monospace"></div>
                <div class="form-group"><label>SEID</label>
                    <input type="text" id="reauth-seid" class="input" style="font-family:monospace"></div>
                <p style="font-size:12px;color:var(--text-muted);">更新后连接 ID 与同步任务保持不变。</p>`;
        }
        this.openModal('modal-reauth');
    },

    async submitReauth() {
        const conn = this._reauthConn;
        if (!conn) return;
        const payload = {};

        if (conn.type === 'baidu') {
            const code = (document.getElementById('reauth-code')?.value || '').trim();
            const rt = (document.getElementById('reauth-refresh-token')?.value || '').trim();
            if (code) payload.code = code;
            else if (rt) payload.refresh_token = rt;
            else { this.toast('请粘贴授权码或 refresh_token', 'warning'); return; }
        } else {
            const uid = (document.getElementById('reauth-uid')?.value || '').trim();
            const cid = (document.getElementById('reauth-cid')?.value || '').trim();
            const seid = (document.getElementById('reauth-seid')?.value || '').trim();
            if (!uid || !cid || !seid) { this.toast('请填完整的 UID / CID / SEID', 'warning'); return; }
            payload.cookies = { UID: uid, CID: cid, SEID: seid };
        }

        try {
            await this.api('POST', `/api/connections/${conn.id}/reauth`, payload);
            this.toast('凭据已更新，同步任务不受影响', 'success');
            this.closeModal('modal-reauth');
            this.loadConnections();
        } catch (e) {
            this.toast('更新失败: ' + e.message, 'error');
        }
    },

    async deleteConnection(id) {
        if (!confirm('确定删除此连接？关联的同步任务也会被删除。')) return;
        try {
            await this.api('DELETE', `/api/connections/${id}`);
            this.toast('已删除', 'success');
            this.loadConnections();
        } catch (e) { this.toast('删除失败: ' + e.message, 'error'); }
    },

    async browseRemote(connId) {
        // Navigate to cloud-files view with this connection pre-selected
        this._cloudFilesConnId = connId;
        this._cloudFilesPath = '/';
        this.switchView('cloud-files');
    },

    // ---- Tasks ----
    async loadTasks() {
        try {
            const data = await this.api('GET', '/api/tasks');
            this.tasks = data.tasks || [];
        } catch (e) {
            this.toast('加载任务失败: ' + e.message, 'error');
            return;
        }

        const container = document.getElementById('tasks-list');
        if (this.tasks.length === 0) {
            container.innerHTML = '<div class="empty-state">暂无任务，点击"创建任务"开始</div>';
            return;
        }

        const modeNames = { bidirectional: '双向同步', upload_only: '仅上传', download_only: '仅下载' };
        const statusMap = {
            idle: { text: '空闲', badge: 'badge-manual' },
            running: { text: '同步中', badge: 'badge-realtime' },
            success: { text: '已同步', badge: 'badge-realtime' },
            error: { text: '错误', badge: 'badge-error' },
            paused: { text: '已暂停', badge: 'badge-both' },
        };

        const html = this.tasks.map(t => {
            const st = statusMap[t.status] || statusMap.idle;
            let progressInfo = '';
            if (t.is_running && t.progress) {
                const done = t.progress.completed_files !== undefined
                    ? t.progress.completed_files
                    : ((t.progress.processed_files || 0) + (t.progress.skipped_files || 0) + (t.progress.failed_files || 0));
                progressInfo = `<span>📊 ${done}/${t.progress.total_files || 0} 文件</span>`;
            }
            return `
                <div class="task-item">
                    <div class="task-item-info">
                        <div class="task-item-name">${this.escape(t.name)}${
                            t.enc_enabled ? ' <span class="badge-enc">🔒 加密</span>' : ''}</div>
                        <div class="task-item-detail">
                            <span>📁 ${this.escape(t.local_path || '/')}</span>
                            <span>☁️ ${this.escape(t.connection_name || '')} → ${this.escape(t.remote_path || '/')}</span>
                            <span>🔄 ${modeNames[t.sync_mode] || t.sync_mode}</span>
                            <span class="badge ${st.badge}">${st.text}</span>
                            ${progressInfo}
                            ${t.last_error ? `<span style="color:var(--color-error)">⚠️ ${this.escape(t.last_error)}</span>` : ''}
                        </div>
                    </div>
                    <div class="task-item-actions">
                        ${t.is_running
                            ? `<button class="btn btn-secondary btn-sm" onclick="app.pauseTask(${t.id})">暂停</button>`
                            : (t.status === 'paused'
                                ? `<button class="btn btn-primary btn-sm" onclick="app.resumeTask(${t.id})">恢复</button>`
                                : `<button class="btn btn-secondary btn-sm" onclick="app.pauseTask(${t.id})">暂停</button>`)
                        }
                        <button class="btn btn-primary btn-sm" onclick="app.syncNow(${t.id})" ${t.is_running ? 'disabled' : ''}>${t.is_running ? '同步中' : '立即同步'}</button>
                        <button class="btn btn-secondary btn-sm" onclick="app.editTask(${t.id})">编辑</button>
                        <button class="btn btn-danger btn-sm" onclick="app.deleteTask(${t.id})">删除</button>
                    </div>
                </div>`;
        }).join('');

        // 同仪表盘：内容没变就别重绘，按住期间也别重绘，否则按钮会在按下
        // 和抬起之间被换掉，click 事件直接丢失。
        if (html !== this._lastTasksHtml && !this._pointerHeld) {
            container.innerHTML = html;
            this._lastTasksHtml = html;
        }
    },

    async openCreateTaskDialog() {
        this.editingTaskId = null;
        document.getElementById('task-modal-title').textContent = '创建同步任务';
        document.getElementById('task-name').value = '';
        document.getElementById('task-local-path').value = '';
        document.getElementById('task-remote-path').value = '/';
        document.getElementById('task-include').value = '';
        document.getElementById('task-exclude').value = '';
        document.getElementById('task-max-size').value = '0';
        document.getElementById('task-enc-enabled').checked = false;
        this.onEncToggle();
        document.getElementById('task-enc-warn').style.display = 'none';
        const keyLinkNew = document.getElementById('task-enc-key-link');
        if (keyLinkNew) keyLinkNew.style.display = 'none';
        document.getElementById('task-interval').value = '30';
        document.querySelector('input[name="sync-mode"][value="bidirectional"]').checked = true;
        document.querySelector('input[name="schedule-type"][value="scheduled"]').checked = true;
        document.getElementById('schedule-interval-group').style.display = 'block';
        this.onSyncModeChange();
        try {
            const data = await this.api('GET', '/api/connections');
            const select = document.getElementById('task-connection');
            select.innerHTML = '<option value="">选择连接...</option>' +
                data.connections.map(c => `<option value="${c.id}">${this.escape(c.name)} (${c.type})</option>`).join('');
        } catch (e) { this.toast('加载连接失败', 'error'); }
        document.getElementById('task-ignored-group').style.display = 'none';
        await this.loadCryptoSettings();
        this.openModal('modal-task');
    },

    async editTask(id) {
        const task = this.tasks.find(t => t.id === id);
        if (!task) return;
        this.editingTaskId = id;
        document.getElementById('task-modal-title').textContent = '编辑任务';
        document.getElementById('task-name').value = task.name;
        document.getElementById('task-local-path').value = task.local_path;
        document.getElementById('task-remote-path').value = task.remote_path;
        document.getElementById('task-include').value = task.filter_include || '';
        document.getElementById('task-exclude').value = task.filter_exclude || '';
        document.getElementById('task-max-size').value = task.max_file_size || 0;
        document.getElementById('task-enc-enabled').checked = !!task.enc_enabled;
        this.onEncToggle();
        document.getElementById('task-enc-warn').style.display = 'none';
        const keyLink = document.getElementById('task-enc-key-link');
        if (keyLink) keyLink.style.display = task.enc_enabled ? '' : 'none';
        document.getElementById('task-interval').value = (task.schedule_interval || 1800) / 60;
        const syncMode = document.querySelector(`input[name="sync-mode"][value="${task.sync_mode}"]`);
        if (syncMode) syncMode.checked = true;
        const schedType = document.querySelector(`input[name="schedule-type"][value="${task.schedule_type}"]`);
        if (schedType) schedType.checked = true;
        this.onSyncModeChange();
        document.getElementById('schedule-interval-group').style.display = task.schedule_type === 'scheduled' ? 'block' : 'none';
        try {
            const data = await this.api('GET', '/api/connections');
            const select = document.getElementById('task-connection');
            select.innerHTML = '<option value="">选择连接...</option>' +
                data.connections.map(c => `<option value="${c.id}" ${c.id === task.connection_id ? 'selected' : ''}>${this.escape(c.name)} (${c.type})</option>`).join('');
        } catch (e) {}
        await this._renderIgnoredList(id);
        await this.loadCryptoSettings();
        this.openModal('modal-task');
    },

    /* 同步方向决定加密这一栏怎么说：仅下载时根本不会上传，写「加密上传」
       会让人以为选错了方向；改成「下载时自动解密」，开关本身仍然要留——
       没有密钥的任务解不开云端的密文。 */
    onSyncModeChange() {
        const mode = (document.querySelector('input[name="sync-mode"]:checked') || {}).value
            || 'bidirectional';
        const downloadOnly = mode === 'download_only';
        const label = document.getElementById('task-enc-label');
        const desc = document.getElementById('task-enc-desc');
        const keyDesc = document.getElementById('task-enc-key-desc');
        if (label) label.textContent = downloadOnly ? '下载时自动解密' : '客户端加密';
        if (desc) {
            desc.innerHTML = downloadOnly
                ? '云端文件如果是本程序加密的，下载落地前会<strong>自动解密</strong>成明文，'
                  + '文件名和路径保持不变。这个任务只往本地写，不会上传任何东西；'
                  + '但<strong>开关仍要勾上</strong>，否则任务拿不到密钥，密文解不开。'
                : '上传前在本地加密，网盘上只有密文，文件名和路径保持不变。'
                  + '<strong>只影响之后新传的文件</strong>，云端已有的明文文件不会重传，下载时原样取回。';
        }
        if (keyDesc) {
            keyDesc.textContent = downloadOnly
                ? ' 这个任务的私钥可以离线解同一目录下的密文。'
                : ' 每个加密任务的私钥会在创建时自动下载一次。';
        }
    },

    /* 勾了加密才有必要提示「还没设置密码」。 */
    onEncToggle() {
        const on = !!(document.getElementById('task-enc-enabled') || {}).checked;
        const keyRow = document.getElementById('task-enc-key-row');
        const keyLink = document.getElementById('task-enc-key-link');
        if (keyRow) keyRow.style.display = on ? '' : 'none';
        if (keyLink && !on) keyLink.style.display = 'none';
        if (on) this.onSyncModeChange();
    },

    async saveTask() {
        const name = document.getElementById('task-name').value.trim();
        const connectionId = parseInt(document.getElementById('task-connection').value);
        const localPath = document.getElementById('task-local-path').value.trim();
        const remotePath = document.getElementById('task-remote-path').value.trim() || '/';
        const syncMode = document.querySelector('input[name="sync-mode"]:checked').value;
        const scheduleType = document.querySelector('input[name="schedule-type"]:checked').value;
        const intervalMin = parseInt(document.getElementById('task-interval').value) || 30;
        const include = document.getElementById('task-include').value.trim();
        const exclude = document.getElementById('task-exclude').value.trim();
        const maxSizeMB = parseInt(document.getElementById('task-max-size').value) || 0;
        const encEnabled = !!document.getElementById('task-enc-enabled').checked;
        if (encEnabled && !this.cryptoReady) {
            document.getElementById('task-enc-warn').style.display = 'block';
            this.toast('请先到「全局设置 → 客户端加密」设置密码', 'warning');
            return;
        }
        if (!name || !connectionId || !localPath) { this.toast('请填写名称、连接和本地目录', 'warning'); return; }
        const payload = {
            name, connection_id: connectionId, local_path: localPath, remote_path: remotePath,
            sync_mode: syncMode, schedule_type: scheduleType,
            schedule_interval: scheduleType === 'scheduled' ? intervalMin * 60 : 0,
            filter_include: include, filter_exclude: exclude,
            max_file_size: maxSizeMB * 1024 * 1024,
            enc_enabled: encEnabled,
        };
        try {
            let r;
            if (this.editingTaskId) {
                r = await this.api('PUT', `/api/tasks/${this.editingTaskId}`, payload);
                this.toast('任务已更新', 'success');
            } else {
                r = await this.api('POST', '/api/tasks', payload);
                this.toast('任务已创建', 'success');
            }
            // 开加密的任务会顺带把「私钥文件」给出来。密码忘了就只剩它了，
            // 所以必须让用户存下来。
            if (r && r.private_key) {
                this._saveJson(r.private_key, `baudusync-task-${r.private_key.task_id}-key.json`);
                this.toast('已导出任务私钥，请离线保存（忘了密码就靠它）', 'success');
            } else if (r && r.key_error) {
                this.toast(r.key_error, 'warning');
            }
            this.closeModal('modal-task');
            this.loadTasks();
        } catch (e) { this.toast('保存失败: ' + e.message, 'error'); }
    },

    async exportTaskKey() {
        const id = this.editingTaskId;
        if (!id) return;
        const pw = window.prompt('重新导出这个任务的私钥需要确认密码。\n' +
                                 '（这个文件等于该任务全部云端文件的解密权）');
        if (!pw) return;
        try {
            const r = await this.api('POST', `/api/tasks/${id}/key`, { password: pw });
            this._saveJson(r, `baudusync-task-${r.task_id}-key.json`);
            this.toast('私钥已导出，请离线保存', 'success');
        } catch (e) { this.toast('导出失败: ' + e.message, 'error'); }
    },

    _saveJson(obj, filename) {
        const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 2000);
    },

    async syncNow(id) {
        try {
            await this.api('POST', `/api/tasks/${id}/sync`);
            this.toast('同步已启动', 'success');
            this.loadTasks();
        } catch (e) { this.toast('启动同步失败: ' + e.message, 'error'); }
    },

    async pauseTask(id) {
        try {
            await this.api('POST', `/api/tasks/${id}/pause`);
            this.toast('任务已暂停', 'info');
            await this._refreshCurrentView();
        } catch (e) { this.toast('暂停失败: ' + e.message, 'error'); }
    },

    async resumeTask(id) {
        try {
            await this.api('POST', `/api/tasks/${id}/resume`);
            this.toast('任务已恢复', 'success');
            await this._refreshCurrentView();
        } catch (e) { this.toast('恢复失败: ' + e.message, 'error'); }
    },

    async cancelTransfer(taskId, transferId) {
        try {
            await this.api('POST', `/api/tasks/${taskId}/cancel-transfer`, { transfer_id: transferId });
            this.toast('已跳过该文件', 'info');
            // No need to refresh the entire view; progress polling will pick it up
        } catch (e) { this.toast('跳过失败: ' + e.message, 'error'); }
    },

    // "Skip" has to mean "stop offering me this file", not "abort this one
    // transfer": the latter left the file queued for the very next cycle, which
    // is why a skipped file came straight back. Cancel the live transfer AND
    // record the decision.
    async skipFile(taskId, transferId, filePath, action, size) {
        const name = this.basename(filePath || '');
        // 先断流、再记账。cancel-transfer 只是在内存里置一个事件，立刻返回；
        // ignore-file 要写 SQLite。顺序反过来的话，一次慢提交就会把「点了
        // 跳过」的反应时间拖到几秒。
        if (transferId != null) {
            const key = `${taskId}:${transferId}`;
            this._skipping.add(key);
            setTimeout(() => this._skipping.delete(key), 10000);
            try {
                await this.api('POST', `/api/tasks/${taskId}/cancel-transfer`,
                               { transfer_id: transferId });
                this.toast(`已跳过 ${name}，正在断流`, 'info');
            } catch (e) {
                // The transfer may have finished between render and click.
            }
        }
        if (!filePath) return;
        try {
            await this.api('POST', `/api/tasks/${taskId}/ignore-file`, {
                path: filePath,
                action: action || '',
                size: size || 0,
            });
        } catch (e) {
            this.toast('跳过失败: ' + e.message, 'error');
        }
    },

    async restoreIgnored(taskId, path) {
        try {
            await this.api('DELETE',
                `/api/tasks/${taskId}/ignore-file?path=${encodeURIComponent(path)}`);
            this.toast('已恢复同步', 'success');
            await this._renderIgnoredList(taskId);
        } catch (e) {
            this.toast('恢复失败: ' + e.message, 'error');
        }
    },

    // Re-queue a single failed or skipped file straight from the transfer
    // panel. The server clears that file's ignore flag and retry backoff, then
    // spawns a sync, so it goes through the normal scan rather than a special
    // one-off path. If a sync is already running the file is simply picked up
    // by the current cycle.
    async retryRecord(taskId, recordId, btn) {
        if (btn) { btn.disabled = true; btn.textContent = '重试中'; }
        try {
            const res = await this.api('POST',
                `/api/tasks/${taskId}/records/${recordId}/retry`);
            if (res && res.status === 'already_synced') {
                this.toast('文件已在云端且未变动，已标记为成功', 'success');
            } else if (res && res.already_running) {
                this.toast('已清除状态，当前轮同步结束后自动补跑一轮', 'success');
            } else {
                this.toast('已重新排队，正在同步', 'success');
            }
            // The old row stays in place until it succeeds; a fresh success row
            // then appears above it, so the reload keeps both visible.
            await this.loadRecords(true);
        } catch (e) {
            this.toast('重试失败: ' + e.message, 'error');
        } finally {
            if (btn) { btn.disabled = false; btn.textContent = '重试'; }
        }
    },

    // Remove one row from the history. Purely cosmetic: the file on either
    // side is untouched, and a file that keeps failing will simply write a
    // fresh failure row on its next cycle.
    async deleteRecord(recordId, btn) {
        if (btn) btn.disabled = true;
        try {
            await this.api('DELETE', `/api/records/${recordId}`);
            const row = btn && btn.closest('.rec-item');
            if (row) {
                row.style.transition = 'opacity .18s, transform .18s';
                row.style.opacity = '0';
                row.style.transform = 'translateX(12px)';
                setTimeout(() => row.remove(), 180);
            }
            this.toast('记录已删除', 'success');
            // Keep the header counts honest without refetching everything.
            setTimeout(() => this.loadRecords(true), 220);
        } catch (e) {
            if (btn) btn.disabled = false;
            this.toast('删除失败: ' + e.message, 'error');
        }
    },

    // One click to re-queue everything that went wrong, across all tasks.
    // The server clears ignore flags + backoff per file and spawns one sync
    // per affected task; rows stay until the files actually succeed.
    async retryAllRecords(btn) {
        if (btn) { btn.disabled = true; btn.textContent = '重试中'; }
        try {
            const res = await this.api('POST', '/api/records/retry-all');
            if (!res || (!res.queued && !res.resolved)) {
                this.toast('没有需要重试的记录', 'info');
            } else {
                const bits = [];
                if (res.resolved) bits.push(`${res.resolved} 条已在云端，直接标记成功`);
                if (res.queued) {
                    bits.push(`${res.queued} 条重新排队`);
                    bits.push(res.already_running && res.already_running.length
                        ? `当前轮结束后自动补跑（${res.already_running.join('、')}）`
                        : `已启动任务（${(res.started || []).join('、')}）`);
                }
                this.toast(bits.join('，'), 'success');
            }
            await this.loadRecords(true);
        } catch (e) {
            this.toast('重试全部失败: ' + e.message, 'error');
        } finally {
            if (btn) { btn.disabled = false; btn.textContent = '重试全部'; }
        }
    },

    async _renderIgnoredList(taskId) {
        const group = document.getElementById('task-ignored-group');
        const list = document.getElementById('task-ignored-list');
        if (!group || !list) return;
        if (!taskId) { group.style.display = 'none'; return; }
        try {
            const data = await this.api('GET', `/api/tasks/${taskId}/ignored`);
            const items = data.ignored || [];
            if (!items.length) { group.style.display = 'none'; return; }
            group.style.display = 'block';
            list.innerHTML = items.map(it => `
                <div class="ignored-item">
                    <span class="path" title="${this.escape(it.file_path)}">${this.escape(it.file_path)}</span>
                    <button class="restore" onclick="app.restoreIgnored(${taskId}, '${this.escapeAttr(it.file_path)}')">恢复</button>
                </div>`).join('');
        } catch (e) {
            group.style.display = 'none';
        }
    },

    // Refresh whatever view is currently active so state changes (pause/resume) are reflected immediately
    async _refreshCurrentView() {
        if (this.currentView === 'dashboard') {
            await this.loadDashboard();
        } else if (this.currentView === 'tasks') {
            await this.loadTasks();
        } else if (this.currentView === 'downloads') {
            await this.loadDownloads();
        } else if (this.currentView === 'logs') {
            await this.loadLogs();
        } else if (this.currentView === 'settings') {
            await this.refreshSettingsActiveCounts();
        }
    },

    async deleteTask(id) {
        if (!confirm('确定删除此任务？')) return;
        try {
            await this.api('DELETE', `/api/tasks/${id}`);
            this.toast('已删除', 'success');
            this.loadTasks();
        } catch (e) { this.toast('删除失败: ' + e.message, 'error'); }
    },

    // ---- Directory Browser ----
    async browseLocalDir(target) {
        this.browserMode = 'local';
        this.browserTarget = target || 'task-local-path';
        this.browserPath = '/';
        this.browserRoot = 'sync';
        this.browserSelection = '/';
        document.getElementById('browser-title').textContent = '浏览本地目录';
        document.getElementById('browser-root-switcher').style.display = 'flex';
        this.updateBrowserRootButtons();
        await this.loadBrowserItems();
        this.openModal('modal-browser');
    },

    async browseRemoteDir() {
        const connId = parseInt(document.getElementById('task-connection').value);
        if (!connId) { this.toast('请先选择云连接', 'warning'); return; }
        this.browserMode = 'remote';
        this.browserPath = '/';
        this.browserSelection = '/';
        this._browserConnId = connId;
        document.getElementById('browser-title').textContent = '浏览远程目录';
        document.getElementById('browser-root-switcher').style.display = 'none';
        await this.loadBrowserItems();
        this.openModal('modal-browser');
    },

    async loadBrowserItems() {
        const listEl = document.getElementById('browser-list');
        const pathEl = document.getElementById('browser-current-path');
        const backBtn = document.getElementById('browser-back-btn');
        const rootLabel = this.browserMode === 'local' && this.browserRoot === 'downloads' ? '下载目录' : '';
        pathEl.textContent = (rootLabel ? rootLabel + ' · ' : '当前路径: ') + this.browserPath;
        // Show back button unless at root
        if (backBtn) {
            backBtn.style.display = this.browserPath === '/' ? 'none' : '';
        }
        listEl.innerHTML = '<div style="padding:20px;color:var(--text-secondary)">加载中...</div>';
        try {
            let entries = [];
            if (this.browserMode === 'local') {
                const data = await this.api('GET', `/api/system/local-dirs?path=${encodeURIComponent(this.browserPath)}&root=${this.browserRoot}`);
                entries = data.entries;
            } else {
                const data = await this.api('GET', `/api/connections/${this._browserConnId}/browse?path=${encodeURIComponent(this.browserPath)}`);
                entries = data.entries;
            }
            if (entries.length === 0) {
                listEl.innerHTML = '<div style="padding:20px;color:var(--text-secondary);text-align:center;line-height:2;">' +
                    '<div style="font-size:32px;margin-bottom:8px;">📂</div>' +
                    '<div>当前目录为空</div>' +
                    '<div style="font-size:13px;color:var(--text-muted);margin-top:4px;">可直接点击下方「选择此目录」使用当前路径</div></div>';
            } else {
                // Sort: directories first, then files
                entries.sort((a, b) => {
                    if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
                    return a.name.localeCompare(b.name, 'zh');
                });
                listEl.innerHTML = entries.map(e => {
                    if (e.is_dir) {
                        return `<div class="browser-item browser-item-dir" onclick="app.browserEnter('${this.escape(e.path)}')">
                            <span class="browser-item-icon">📁</span>
                            <span class="browser-item-name">${this.escape(e.name)}</span>
                        </div>`;
                    } else {
                        const sizeStr = e.size != null ? this.formatSize(e.size) : '';
                        const ext = e.name.split('.').pop().toLowerCase();
                        let icon = '📄';
                        if (['jpg','jpeg','png','gif','bmp','webp','svg','heic','raf','cr2','arw','dng','xmp'].includes(ext)) icon = '🖼️';
                        else if (['mp4','mkv','avi','mov','wmv','flv','rmvb'].includes(ext)) icon = '🎬';
                        else if (['mp3','flac','ape','wav','aac','ogg'].includes(ext)) icon = '🎵';
                        else if (['zip','rar','7z','tar','gz','bz2'].includes(ext)) icon = '📦';
                        else if (['pdf'].includes(ext)) icon = '📕';
                        else if (['doc','docx'].includes(ext)) icon = '📘';
                        else if (['xls','xlsx'].includes(ext)) icon = '📗';
                        else if (['ppt','pptx'].includes(ext)) icon = '📙';
                        else if (['txt','md','json','xml','csv','log'].includes(ext)) icon = '📃';
                        return `<div class="browser-item browser-item-file">
                            <span class="browser-item-icon">${icon}</span>
                            <span class="browser-item-name">${this.escape(e.name)}</span>
                            ${sizeStr ? `<span class="browser-item-size">${sizeStr}</span>` : ''}
                        </div>`;
                    }
                }).join('');
            }
        } catch (e) {
            listEl.innerHTML = `<div style="padding:20px;color:var(--color-error)">${e.message}</div>`;
        }
    },

    browserEnter(path) {
        this.browserPath = path;
        this.browserSelection = path;
        this.loadBrowserItems();
    },

    browserGoUp() {
        if (this.browserPath === '/') return;
        const parts = this.browserPath.split('/').filter(Boolean);
        parts.pop();
        this.browserPath = '/' + parts.join('/');
        this.browserSelection = this.browserPath;
        this.loadBrowserItems();
    },

    switchBrowserRoot(root) {
        this.browserRoot = root;
        this.browserPath = '/';
        this.browserSelection = '/';
        this.updateBrowserRootButtons();
        this.loadBrowserItems();
    },

    updateBrowserRootButtons() {
        const syncBtn = document.getElementById('browser-root-sync');
        const dlBtn = document.getElementById('browser-root-downloads');
        if (this.browserRoot === 'sync') {
            syncBtn.className = 'btn btn-sm btn-primary';
            dlBtn.className = 'btn btn-sm btn-secondary';
        } else {
            syncBtn.className = 'btn btn-sm btn-secondary';
            dlBtn.className = 'btn btn-sm btn-primary';
        }
    },

    confirmBrowserSelection() {
        // 目录浏览器的选中有多个去处：任务表单的本地/远程目录，或者解密页的
        // 源目录/输出目录。browserTarget 记录这一次要给谁。
        const targetId = this.browserTarget || 'task-local-path';
        if (this.browserMode === 'local') {
            const prefix = this.browserRoot === 'downloads' ? '/downloads' : '/sync';
            const field = document.getElementById(targetId);
            if (field) field.value = prefix + this.browserSelection;
            if (targetId === 'decrypt-src') this.onDecryptSrcPicked();
        } else {
            document.getElementById('task-remote-path').value = this.browserSelection || '/';
        }
        this.browserTarget = null;
        this.closeModal('modal-browser');
    },

    // ---- 离线解密 ----
    // 这一页不碰同步任务、不碰本机的加密设置：密钥来自每个文件头里的钥匙牌，
    // 所以在一台从没设置过密码的机器上，只要挂载了目录 + 知道密码就能解。

    _fmtSize(n) {
        const v = Number(n) || 0;
        if (v < 1024) return `${v} B`;
        const units = ['KB', 'MB', 'GB', 'TB'];
        let x = v / 1024, i = 0;
        while (x >= 1024 && i < units.length - 1) { x /= 1024; i += 1; }
        return `${x.toFixed(x >= 10 ? 0 : 1)} ${units[i]}`;
    },

    async loadDecryptView() {
        // 把正在跑的（或者刚跑完的）那个任务接回来：刷新页面、切走再切回来
        // 都不该把进度弄丢。
        try {
            const r = await this.api('GET', '/api/decrypt/jobs');
            const jobs = (r && r.jobs) || [];
            if (jobs.length) {
                this.decryptJob = jobs[0];
                this.renderDecryptJob();
                if (['queued', 'running'].includes(jobs[0].status)) this.startDecryptPoll();
            }
        } catch (e) {
            // 后端还没升上来时不该让整个视图空白
        }
    },

    async browseDecryptDir(which) {
        const id = which === 'src' ? 'decrypt-src' : 'decrypt-dst';
        const field = document.getElementById(id);
        const current = (field.value || '').trim();
        this.browserMode = 'local';
        this.browserTarget = id;
        // 从当前值猜根：/downloads 开头就是下载目录，否则按用途给个默认
        this.browserRoot = current.startsWith('/downloads')
            ? 'downloads'
            : (current.startsWith('/sync') ? 'sync' : (which === 'dst' ? 'downloads' : 'sync'));
        const rel = current.replace(/^\/downloads/, '').replace(/^\/sync/, '');
        this.browserPath = rel || '/';
        this.browserSelection = this.browserPath;
        document.getElementById('browser-title').textContent =
            which === 'src' ? '选择要解密的目录' : '选择解密输出目录';
        document.getElementById('browser-root-switcher').style.display = 'flex';
        this.updateBrowserRootButtons();
        await this.loadBrowserItems();
        this.openModal('modal-browser');
    },

    // 选好源目录后顺手给个输出目录建议（用户自己填过就不动）
    onDecryptSrcPicked() {
        const src = (document.getElementById('decrypt-src').value || '').trim();
        const dstEl = document.getElementById('decrypt-dst');
        if (!src || (dstEl.value || '').trim()) return;
        const base = src.split('/').filter(Boolean).pop() || 'decrypt';
        const norm = src.replace(/\/+$/, '');
        const picks = [`/downloads/${base}-明文`, `/sync/${base}-明文`];
        dstEl.value = picks.find(p => p !== norm && !p.startsWith(norm + '/')) || picks[0];
    },

    async scanDecrypt() {
        const src = (document.getElementById('decrypt-src').value || '').trim();
        const out = document.getElementById('decrypt-scan-result');
        if (!src) { this.toast('请先选择要解密的目录', 'warning'); return; }
        out.textContent = '扫描中…';
        try {
            const r = await this.api('POST', '/api/decrypt/scan', { path: src });
            if (!r.encrypted) {
                // 说清楚为什么没有——这里的文件本来就是明文，不是功能坏了
                out.textContent = r.total
                    ? `这个目录里的 ${r.total} 个文件都是明文，没有可解密的密文。`
                      + '加密只作用于云端，同步到本地的文件已经自动解密，'
                      + '要解密得先把云端那份密文下载到 /sync 或 /downloads 下。'
                    : '这个目录里没有文件。';
                return;
            }
            let txt = `共 ${r.encrypted} 个密文（${this._fmtSize(r.bytes)}）`;
            if (r.syno && r.bsenc) {
                txt += `，群晖格式 ${r.syno} 个 + BSENC ${r.bsenc} 个`;
            } else if (r.syno) {
                txt += '，都是群晖 Cloud Sync 格式';
            }
            if (r.plain) txt += `，另有 ${r.plain} 个未加密文件`;
            const unkeyed = (r.bsenc || 0) - (r.with_keyblock || 0);
            if (unkeyed > 0) {
                txt += `；其中 ${unkeyed} 个文件头里没有钥匙牌，`
                     + `只能用任务私钥文件解，密码解不了`;
            }
            out.textContent = txt + '。';
        } catch (e) {
            out.textContent = '';
            this.toast(e.message || '扫描失败', 'error');
        }
    },

    // 读界面上选的密钥文件。文件只在内存里过一遍，不上传也不落盘——
    // 里面是解密权，留在服务器上没有任何好处。
    async _readKeyfiles() {
        const input = document.getElementById('decrypt-keyfiles');
        const files = Array.from((input && input.files) || []);
        const out = [];
        for (const f of files) {
            let data;
            try {
                data = JSON.parse(await f.text());
            } catch (e) {
                throw new Error(`密钥文件 ${f.name} 不是合法的 JSON`);
            }
            out.push(data);
        }
        return out;
    },

    async onDecryptKeysPicked() {
        const info = document.getElementById('decrypt-keyfiles-info');
        if (!info) return;
        try {
            const files = await this._readKeyfiles();
            if (!files.length) { info.textContent = ''; return; }
            const tasks = [];
            let bundle = 0, unknown = 0;
            files.forEach(d => {
                if (d && d.format === 'bsenc-taskkey' && d.task_id) {
                    tasks.push(Number(d.task_id));
                } else if (d && d.format === 'bsenc-keybundle') {
                    bundle += 1;
                } else {
                    unknown += 1;
                }
            });
            const bits = [];
            if (tasks.length) bits.push(`任务私钥 ${tasks.length} 把（任务 ${tasks.join('、')}）`);
            if (bundle) bits.push(`密钥包 ${bundle} 份（仍需填密码）`);
            if (unknown) bits.push(`${unknown} 个认不出来`);
            info.textContent = `已选 ${files.length} 个文件：${bits.join('，')}。`;
        } catch (e) {
            info.textContent = e.message || '读不出密钥文件';
        }
    },

    async startDecrypt() {
        const src = (document.getElementById('decrypt-src').value || '').trim();
        const dst = (document.getElementById('decrypt-dst').value || '').trim();
        const pw = document.getElementById('decrypt-password').value;
        if (!src || !dst) { this.toast('请选择要解密的目录和输出目录', 'warning'); return; }
        let keyfiles;
        try {
            keyfiles = await this._readKeyfiles();
        } catch (e) {
            this.toast(e.message, 'error');
            return;
        }
        if (!pw && !keyfiles.length) {
            this.toast('请输入加密密码，或者选上导出的密钥文件', 'warning');
            return;
        }
        const btn = document.getElementById('decrypt-start-btn');
        btn.disabled = true;
        try {
            const payload = {
                src, dst, password: pw,
                copy_plain: document.getElementById('decrypt-copy-plain').checked,
                overwrite: document.getElementById('decrypt-overwrite').checked,
            };
            if (keyfiles.length) payload.keyfiles = keyfiles;
            const job = await this.api('POST', '/api/decrypt/jobs', payload);
            // 密码用完就清掉，别留在输入框里被后来的人看到
            document.getElementById('decrypt-password').value = '';
            this.decryptJob = job;
            this.renderDecryptJob();
            this.startDecryptPoll();
        } catch (e) {
            this.toast(e.message || '启动解密失败', 'error');
        } finally {
            btn.disabled = false;
        }
    },

    startDecryptPoll() {
        if (this.decryptTimer) return;
        this.decryptTimer = setInterval(() => this.pollDecrypt(), 1000);
    },

    stopDecryptPoll() {
        if (this.decryptTimer) {
            clearInterval(this.decryptTimer);
            this.decryptTimer = null;
        }
    },

    async pollDecrypt() {
        if (!this.decryptJob) { this.stopDecryptPoll(); return; }
        try {
            const job = await this.api('GET', `/api/decrypt/jobs/${this.decryptJob.id}`);
            this.decryptJob = job;
            this.renderDecryptJob();
            if (!['queued', 'running'].includes(job.status)) {
                this.stopDecryptPoll();
                const ok = job.status === 'done' && !job.failed;
                this.toast(job.message || '解密结束', ok ? 'success' : 'warning');
            }
        } catch (e) {
            this.stopDecryptPoll();
        }
    },

    renderDecryptJob() {
        const job = this.decryptJob;
        if (!job) return;
        const section = document.getElementById('decrypt-progress-section');
        if (!section) return;
        section.style.display = '';

        const running = ['queued', 'running'].includes(job.status);
        const bar = document.getElementById('decrypt-bar');
        bar.style.width = `${job.percent || 0}%`;
        bar.className = 'progress-fill';
        if (job.status === 'done') bar.style.background = 'var(--color-success)';
        else if (job.status === 'failed') bar.style.background = 'var(--color-error, #ef4444)';
        else if (job.status === 'cancelled') bar.style.background = 'var(--text-secondary)';
        else { bar.style.background = ''; bar.className = 'progress-fill progress-fill-download'; }

        const names = { queued: '排队中', running: '解密中', done: '已完成',
                        failed: '失败', cancelled: '已取消' };
        document.getElementById('decrypt-job-title').textContent =
            `解密进度 · ${names[job.status] || job.status}`;

        const srcBase = (job.src || '').replace(/\/+$/, '').split('/').pop() || job.src;
        let desc = `${srcBase} → ${job.dst}`;
        if (job.current) desc = `${srcBase} → ${job.dst} · 正在处理 ${job.current}`;
        else if (job.message) desc = `${srcBase} → ${job.dst} · ${job.message}`;
        document.getElementById('decrypt-job-desc').textContent = desc;

        const parts = [
            `${job.processed || 0}/${job.total || 0}`,
            `${job.decrypted || 0} 个解密`,
        ];
        if (job.copied) parts.push(`${job.copied} 个复制`);
        if (job.skipped) parts.push(`${job.skipped} 个跳过`);
        if (job.failed) parts.push(`${job.failed} 个失败`);
        if (job.keys) parts.push(`${job.keys} 把导入密钥`);
        if (job.bytes_out) parts.push(this._fmtSize(job.bytes_out));
        if (job.elapsed) parts.push(`用时 ${job.elapsed}s`);
        document.getElementById('decrypt-job-stats').textContent = parts.join(' · ');

        const errBox = document.getElementById('decrypt-job-errors');
        const errs = job.errors || [];
        if (!errs.length) {
            errBox.innerHTML = '';
        } else {
            const rows = errs.slice(0, 8).map(e =>
                `<div class="decrypt-error-row">${this._esc(e.path)} — ${this._esc(e.error)}</div>`
            ).join('');
            errBox.innerHTML = rows
                + (errs.length > 8 ? `<div class="decrypt-error-row">…另有 ${errs.length - 8} 个失败</div>` : '');
        }

        document.getElementById('decrypt-cancel-btn').style.display = running ? '' : 'none';
    },

    async cancelDecrypt() {
        if (!this.decryptJob) return;
        try {
            await this.api('POST', `/api/decrypt/jobs/${this.decryptJob.id}/cancel`);
            this.toast('正在取消…', 'info');
        } catch (e) {
            this.toast(e.message || '取消失败', 'error');
        }
    },

    _esc(s) {
        return String(s == null ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;')
            .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    },

    // ---- Settings / About ----
    async loadSettingsView() {
        // Refresh connection list and system info
        const connPromise = this.loadConnections();
        try {
            const info = await this.api('GET', '/api/system/info');
            const el = id => document.getElementById(id);
            if (el('settings-info-version'))  el('settings-info-version').textContent  = info.version || '—';
            if (el('settings-info-data'))     el('settings-info-data').textContent     = info.data_dir || '—';
            if (el('settings-info-download')) el('settings-info-download').textContent = info.download_dir || '—';
            if (el('settings-info-sync'))     el('settings-info-sync').textContent     = info.sync_dir || '—';
            if (el('settings-info-active'))   el('settings-info-active').textContent   = String(info.active_tasks ?? '—');
            if (el('settings-info-downloads'))el('settings-info-downloads').textContent= String(info.active_downloads ?? '—');
        } catch (e) { /* system info optional */ }

        // Runtime settings (currently just the per-task upload concurrency)
        try {
            const s = await this.api('GET', '/api/system/settings');
            const input = document.getElementById('setting-sync-concurrency');
            if (input && s) {
                const lim = (s.limits && s.limits.sync_concurrency) || { min: 1, max: 16 };
                const dflt = (s.defaults && s.defaults.sync_concurrency);
                input.min = lim.min;
                input.max = lim.max;
                input.value = s.sync_concurrency;
                input.dataset.default = dflt == null ? '' : String(dflt);
            }
            if (s && s.notify) this._applyNotifySettings(s.notify, s.limits || {});
        } catch (e) { /* settings optional */ }
        this.loadCryptoSettings();
        await connPromise;
    },

    /* 同步完成通知：把服务端配置回填到表单。token 只回填打码值，
       留空表示「不修改」，否则保存时会把真实 token 覆盖成星号。 */
    _applyNotifySettings(n, limits) {
        const el = id => document.getElementById(id);
        const device = el('setting-notify-device');
        const url = el('setting-notify-url');
        const token = el('setting-notify-token');
        const quiet = el('setting-notify-quiet');
        const enabled = el('setting-notify-enabled');
        const insecure = el('setting-notify-insecure');
        const digest = el('setting-notify-digest');
        const digestHours = el('setting-notify-digest-hours');
        if (device) device.value = n.device || '';
        if (url) url.value = n.url || '';
        if (token) {
            // 不要清空已经敲进去的 token。设置页每次切回来都会重新拉配置，
            // 以前这里无条件 value=''，于是「填 token → 去看一眼别的页面 →
            // 回来点保存」提交的是空串，而后端把空串当「不修改」——界面提示
            // 保存成功，token 却从没落库，测试发送只会回「请先填写 Token」。
            // 只有真正保存成功后才清空（见 saveNotifySettings）。
            token.placeholder = n.token_set
                ? `已保存：${n.token_masked}（留空则不修改）`
                : '从 Heimdallr 的 .env 里取分组 token';
        }
        if (quiet) {
            const lim = (limits && limits.notify_quiet) || { min: 10, max: 3600 };
            quiet.min = lim.min;
            quiet.max = lim.max;
            quiet.value = n.quiet;
        }
        if (enabled) enabled.checked = !!n.enabled;
        if (insecure) insecure.checked = !!n.insecure;
        if (digest) digest.checked = !!n.digest_enabled;
        if (digestHours) {
            const lim = (limits && limits.notify_digest_hours) || { min: 1, max: 72 };
            digestHours.min = lim.min;
            digestHours.max = lim.max;
            digestHours.value = n.digest_hours == null ? 6 : n.digest_hours;
        }
    },

    /* ---- 客户端加密 ---- */
    async loadCryptoSettings() {
        try {
            this._applyCryptoState(await this.api('GET', '/api/system/crypto'));
        } catch (e) { /* 加密状态拿不到不该影响其它设置 */ }
    },

    _applyCryptoState(st) {
        if (!st) return;
        const el = id => document.getElementById(id);
        const badge = el('setting-crypto-state');
        const initialized = !!st.initialized;
        const unlocked = !!st.unlocked;
        // 任务表单要用它决定「加密」能不能勾
        this.cryptoReady = initialized && unlocked;

        const show = (id, on) => { const n = el(id); if (n) n.style.display = on ? '' : 'none'; };
        // 没设置过密码 → 只给「设置密码」；设置过但自动解锁失败 → 给「解锁」
        show('setting-crypto-setup-row', !initialized);
        show('setting-crypto-setup-btn', !initialized);
        show('setting-crypto-unlock-row', initialized && !unlocked);
        show('setting-crypto-unlock-btn', initialized && !unlocked);
        const unlLabel = document.querySelector('#setting-crypto-unlock-row span');
        if (unlLabel) unlLabel.textContent = '输入密码解锁';
        show('setting-crypto-change-btn', initialized && unlocked);
        show('setting-crypto-export-btn', initialized && unlocked);

        if (badge) {
            let text = '未设置', color = 'var(--text-secondary)';
            if (initialized && unlocked) { text = '已启用'; color = 'var(--color-success)'; }
            else if (initialized) { text = '待解锁'; color = 'var(--color-warning)'; }
            if (st.tasks) text += ` · ${st.tasks} 个任务`;
            badge.textContent = text;
            badge.style.color = color;
        }
    },

    _cryptoResult(msg, ok) {
        const out = document.getElementById('setting-crypto-result');
        if (!out) return;
        out.textContent = msg || '';
        out.style.color = ok ? 'var(--color-success)' : 'var(--color-danger)';
    },

    async setupCrypto() {
        const input = document.getElementById('setting-crypto-password');
        const pw = ((input && input.value) || '').trim();
        if (pw.length < 8) {
            this._cryptoResult('密码至少 8 位', false);
            if (input) input.focus();
            return;
        }
        if (!confirm('密码忘了就再也解不开云端的加密文件，本产品没有找回途径。\n\n确定用这个密码吗？')) return;
        const btn = document.getElementById('setting-crypto-setup-btn');
        if (btn) btn.disabled = true;
        try {
            const r = await this.api('POST', '/api/system/crypto/setup', { password: pw });
            if (input) input.value = '';
            this._applyCryptoState(r.state);
            this._cryptoResult('已设置，重启后会自动继续同步', true);
            this.toast('加密密码已设置', 'success');
        } catch (e) {
            this._cryptoResult(e.message, false);
        } finally {
            if (btn) btn.disabled = false;
        }
    },

    async unlockCrypto() {
        const input = document.getElementById('setting-crypto-unlock');
        const pw = ((input && input.value) || '').trim();
        if (!pw) { this._cryptoResult('请输入密码', false); return; }
        const btn = document.getElementById('setting-crypto-unlock-btn');
        if (btn) btn.disabled = true;
        try {
            const r = await this.api('POST', '/api/system/crypto/unlock', { password: pw });
            if (input) input.value = '';
            this._applyCryptoState(r.state);
            this._cryptoResult(r.message || '已解锁', true);
        } catch (e) {
            this._cryptoResult(e.message, false);
        } finally {
            if (btn) btn.disabled = false;
        }
    },

    toggleCryptoChange() {
        const row = document.getElementById('setting-crypto-change-row');
        const confirmBtn = document.getElementById('setting-crypto-change-confirm');
        const open = !row || row.style.display === 'none';
        if (row) row.style.display = open ? '' : 'none';
        if (confirmBtn) confirmBtn.style.display = open ? '' : 'none';
        this._cryptoResult('', true);
    },

    toggleCryptoExport() {
        const row = document.getElementById('setting-crypto-export-row');
        const btn = document.getElementById('setting-crypto-export-confirm');
        const open = !row || row.style.display === 'none';
        if (row) row.style.display = open ? '' : 'none';
        if (btn) btn.style.display = open ? '' : 'none';
        this._cryptoResult('', true);
        if (open) {
            const input = document.getElementById('setting-crypto-export-password');
            if (input) input.focus();
        }
    },

    /* 导出的这串东西 + 密码 = 全部文件的解密权，所以必须重输密码确认。 */
    async exportCryptoKeys() {
        const input = document.getElementById('setting-crypto-export-password');
        const pw = ((input && input.value) || '').trim();
        if (!pw) { this._cryptoResult('请输入密码', false); return; }
        const btn = document.getElementById('setting-crypto-export-confirm');
        if (btn) btn.disabled = true;
        try {
            const r = await this.api('POST', '/api/system/crypto/export', { password: pw });
            if (input) input.value = '';
            const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
            this._saveJson(r, `baudusync-keys-${stamp}.json`);
            this.toggleCryptoExport();
            this._cryptoResult(`已导出（${r.keys.length} 个任务的密钥），请连密码一起保管`, true);
        } catch (e) {
            this._cryptoResult(e.message, false);
        } finally {
            if (btn) btn.disabled = false;
        }
    },

    async changeCryptoPassword() {
        const oldEl = document.getElementById('setting-crypto-old');
        const newEl = document.getElementById('setting-crypto-new');
        const oldPw = ((oldEl && oldEl.value) || '').trim();
        const newPw = ((newEl && newEl.value) || '').trim();
        if (!oldPw) { this._cryptoResult('请输入原密码', false); return; }
        if (newPw.length < 8) { this._cryptoResult('新密码至少 8 位', false); return; }
        const btn = document.getElementById('setting-crypto-change-confirm');
        if (btn) btn.disabled = true;
        try {
            const r = await this.api('POST', '/api/system/crypto/password',
                                     { old: oldPw, new: newPw });
            if (oldEl) oldEl.value = '';
            if (newEl) newEl.value = '';
            this.toggleCryptoChange();
            this._applyCryptoState(r.state);
            this._cryptoResult(r.message || '密码已更换', true);
        } catch (e) {
            this._cryptoResult(e.message, false);
        } finally {
            if (btn) btn.disabled = false;
        }
    },

    /* silent=true 时不弹成功 toast，供「保存并发送测试」复用。 */
    async saveNotifySettings(silent) {
        const el = id => document.getElementById(id);
        const urlEl = el('setting-notify-url');
        const tokenEl = el('setting-notify-token');
        const quietEl = el('setting-notify-quiet');
        const btn = el('setting-notify-save');
        if (!urlEl || !quietEl) return false;

        const url = (urlEl.value || '').trim();
        if (url && !/^https?:\/\//i.test(url)) {
            if (!silent) {
                this.toast('网关地址要以 http:// 或 https:// 开头', 'error');
                urlEl.focus();
            }
            return false;
        }
        const min = parseInt(quietEl.min, 10) || 10;
        const max = parseInt(quietEl.max, 10) || 3600;
        const quiet = parseInt(quietEl.value, 10);
        if (!Number.isFinite(quiet) || quiet < min || quiet > max) {
            if (!silent) {
                this.toast(`静默时间要在 ${min}–${max} 秒之间`, 'error');
                quietEl.focus();
            }
            return false;
        }

        const enabledEl = el('setting-notify-enabled');
        const insecureEl = el('setting-notify-insecure');
        const deviceEl = el('setting-notify-device');
        const digestEl = el('setting-notify-digest');
        const digestHoursEl = el('setting-notify-digest-hours');

        // 汇总间隔：按小时取整数，范围由后端给的 limits 决定（1–72）
        const dMin = parseInt(digestHoursEl && digestHoursEl.min, 10) || 1;
        const dMax = parseInt(digestHoursEl && digestHoursEl.max, 10) || 72;
        const dHours = parseInt(digestHoursEl ? digestHoursEl.value : '', 10);
        if (!Number.isFinite(dHours) || dHours < dMin || dHours > dMax) {
            if (!silent) {
                this.toast(`汇总间隔要在 ${dMin}–${dMax} 小时之间`, 'error');
                if (digestHoursEl) digestHoursEl.focus();
            }
            return false;
        }

        const payload = {
            notify: {
                enabled: !!(enabledEl && enabledEl.checked),
                url: url,
                quiet: quiet,
                insecure: !!(insecureEl && insecureEl.checked),
                device: (deviceEl ? deviceEl.value : '').trim(),
                digest_enabled: !!(digestEl && digestEl.checked),
                digest_hours: dHours,
            }
        };
        // 空 token = 不修改：界面上是打码值，照原样提交会把真 token 写坏
        const token = (tokenEl ? tokenEl.value : '').trim();
        if (token) payload.notify.token = token;

        if (btn) btn.disabled = true;
        try {
            const res = await this.api('PUT', '/api/system/settings', payload);
            if (res && res.notify) this._applyNotifySettings(res.notify, {});
            if (tokenEl) tokenEl.value = '';
            // token 是「留空即不修改」，所以缺 token 时保存照样成功；这里必须
            // 明确说出来，否则用户以为配好了，一点测试才失败。
            const noToken = !!(res && res.notify && !res.notify.token_set);
            if (!silent) {
                if (noToken) {
                    this.toast('已保存，但还没填「分组 Token」——没有 token 通知发不出去', 'error');
                } else {
                    const digestOn = !!(digestEl && digestEl.checked);
                    this.toast(payload.notify.enabled
                        ? `通知已开启，静默 ${quiet} 秒后推送` +
                          (digestOn ? `，每 ${dHours} 小时汇总一次` : '')
                        : '通知已关闭', 'success');
                }
                if (btn) {
                    btn.classList.add('saved');
                    setTimeout(() => btn.classList.remove('saved'), 1200);
                }
            }
            return true;
        } catch (e) {
            if (!silent) this.toast('保存失败: ' + e.message, 'error');
            return false;
        } finally {
            if (btn) btn.disabled = false;
        }
    },

    /* 先保存再发测试：避免「改了地址没保存就点测试」发到旧地址上去。 */
    async testNotify() {
        const btn = document.getElementById('setting-notify-test');
        const out = document.getElementById('setting-notify-result');
        if (btn) btn.disabled = true;
        if (out) { out.textContent = '正在保存并发送…'; out.className = 'notify-result'; }
        try {
            if (!await this.saveNotifySettings(true)) {
                if (out) { out.textContent = '请先补全网关地址和静默时间'; out.className = 'notify-result err'; }
                return;
            }
            const res = await this.api('POST', '/api/system/notify/test');
            if (out) {
                out.textContent = res.ok
                    ? `已送达 ${res.endpoint || ''} · HTTP ${res.status} · ${String(res.message || '').slice(0, 120)}`
                    : `发送失败：${res.message || '未知错误'}`;
                out.className = 'notify-result ' + (res.ok ? 'ok' : 'err');
            }
            this.toast(res.ok ? '测试通知已发出，去手机上看看' : '测试发送失败：' + (res.message || ''),
                       res.ok ? 'success' : 'error');
        } catch (e) {
            if (out) { out.textContent = '发送失败：' + e.message; out.className = 'notify-result err'; }
            this.toast('测试发送失败: ' + e.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    },

    /* 预览汇总：按「最近 N 小时」真实统计并推送一条，不动下次推送的时间点。
       这段时间没传东西时后端会跳过（不往手机上发空消息），这里如实说明。 */
    async testDigest() {
        const btn = document.getElementById('setting-notify-digest-test');
        const out = document.getElementById('setting-notify-result');
        if (btn) btn.disabled = true;
        if (out) { out.textContent = '正在统计最近一段时间的传输…'; out.className = 'notify-result'; }
        try {
            if (!await this.saveNotifySettings(true)) {
                if (out) { out.textContent = '请先补全网关地址和分组 Token'; out.className = 'notify-result err'; }
                return;
            }
            const res = await this.api('POST', '/api/system/notify/digest');
            if (out) {
                if (res && res.skipped) {
                    out.textContent = '这段时间没有传输，正式运行时也不会发这条';
                    out.className = 'notify-result';
                } else if (res && res.ok) {
                    // 排版用「/」串起来，免得在窄屏里堆成一片
                    out.textContent = '已发送：' + String(res.body || '').replace(/\n/g, ' / ');
                    out.className = 'notify-result ok';
                } else {
                    out.textContent = '发送失败：' + ((res && res.message) || '未知错误');
                    out.className = 'notify-result err';
                }
            }
            if (res && res.ok && !res.skipped) {
                this.toast('汇总已发出，去手机上看看排版', 'success');
            }
        } catch (e) {
            if (out) { out.textContent = '发送失败：' + e.message; out.className = 'notify-result err'; }
            this.toast('汇总发送失败: ' + e.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    },

    async saveSyncConcurrency() {
        const input = document.getElementById('setting-sync-concurrency');
        const btn = document.getElementById('setting-sync-concurrency-save');
        if (!input) return;
        // Accept only whole numbers inside the range the API advertises.
        const min = parseInt(input.min, 10) || 1;
        const max = parseInt(input.max, 10) || 16;
        const value = parseInt(input.value, 10);
        if (!Number.isFinite(value) || value < min || value > max) {
            this.toast(`请输入 ${min}–${max} 之间的整数`, 'error');
            input.focus();
            return;
        }
        if (btn) btn.disabled = true;
        try {
            const res = await this.api('PUT', '/api/system/settings', { sync_concurrency: value });
            input.value = res.sync_concurrency;
            this.toast(`并发上传数量已设为 ${res.sync_concurrency}，下一轮同步生效`, 'success');
            if (btn) {
                btn.classList.add('saved');
                setTimeout(() => btn.classList.remove('saved'), 1200);
            }
        } catch (e) {
            this.toast('保存失败: ' + e.message, 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    },

    loadAboutView() {
        // Best-effort: pull version from system info
        this.api('GET', '/api/system/info').then(info => {
            const el = document.getElementById('about-version-text');
            if (el && info && info.version) el.textContent = info.version;
        }).catch(() => {});
    },

    // ---- Cloud Files Browser (full page) ----
    _cloudFilesConnId: null,
    _cloudFilesPath: '/',

    async loadCloudFilesView() {
        const tabsEl = document.getElementById('cloud-files-tabs');
        const area = document.getElementById('cloud-files-area');
        try {
            const data = await this.api('GET', '/api/connections');
            const conns = data.connections || [];
            this.connections = conns;
        } catch (e) {
            tabsEl.innerHTML = '';
            area.innerHTML = '<div class="empty-state">加载连接失败</div>';
            return;
        }

        if (this.connections.length === 0) {
            tabsEl.innerHTML = '';
            area.innerHTML = '<div class="empty-state">暂无云连接，请先在「全局设置」中添加连接</div>';
            return;
        }

        // Render tab bar
        const typeIcons = { baidu: '📦', '115': '💾' };
        tabsEl.innerHTML = this.connections.map(c => `
            <button class="conn-tab" data-conn-id="${c.id}" onclick="app.selectCloudTab(${c.id})">
                <span class="conn-tab-icon">${typeIcons[c.type] || '☁️'}</span>
                <span class="conn-tab-name">${this.escape(c.name)}</span>
            </button>`).join('');

        // Auto-select: use _cloudFilesConnId if set (from "浏览" button), otherwise pick first
        if (!this._cloudFilesConnId || !this.connections.find(c => c.id === this._cloudFilesConnId)) {
            this._cloudFilesConnId = this.connections[0].id;
        }
        // Reset path when switching to a fresh view
        this._cloudFilesPath = '/';
        this._updateCloudTabsActive();
        await this.loadCloudFiles('/');
    },

    _updateCloudTabsActive() {
        document.querySelectorAll('.conn-tab').forEach(tab => {
            tab.classList.toggle('active', parseInt(tab.dataset.connId) === this._cloudFilesConnId);
        });
    },

    selectCloudTab(connId) {
        if (this._cloudFilesConnId === connId) return;
        this._cloudFilesConnId = connId;
        this._cloudFilesPath = '/';
        this._updateCloudTabsActive();
        this.loadCloudFiles('/');
    },

    async loadCloudFiles(path) {
        const connId = this._cloudFilesConnId;
        if (!connId) {
            document.getElementById('cloud-files-area').innerHTML =
                '<div class="empty-state">请选择一个云连接开始浏览</div>';
            return;
        }
        if (path !== undefined) this._cloudFilesPath = path;
        const currentPath = this._cloudFilesPath;

        const area = document.getElementById('cloud-files-area');
        area.innerHTML = '<div style="padding:20px;color:var(--text-secondary)">加载中...</div>';

        try {
            const data = await this.api('GET', `/api/connections/${connId}/browse?path=${encodeURIComponent(currentPath)}`);
            const entries = data.entries || [];

            // Sort: directories first, then files
            entries.sort((a, b) => {
                if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
                return a.name.localeCompare(b.name, 'zh');
            });

            let html = '<div class="cloud-files-toolbar">';
            html += `<button class="cloud-files-back" ${currentPath === '/' ? 'disabled' : ''} onclick="app.cloudFilesGoUp()">`;
            html += '<svg viewBox="0 0 24 24" width="14" height="14"><path fill="currentColor" d="M20 11H7.83l5.59-5.59L12 4l-8 8 8 8 1.41-1.41L7.83 13H20v-2z"/></svg>';
            html += ' 返回上级</button>';
            html += `<div class="cloud-files-path">${this.escape(currentPath)}</div>`;
            html += '</div>';

            if (entries.length === 0) {
                html += '<div class="empty-state">当前目录为空</div>';
            } else {
                html += '<div class="cloud-files-list">';
                for (const e of entries) {
                    const icon = e.is_dir ? '📁' : this.getFileIcon(e.name);
                    const sizeStr = !e.is_dir && e.size != null ? this.formatSize(e.size) : '';
                    const escapedPath = this.escape(e.path);
                    const escapedName = this.escape(e.name);

                    if (e.is_dir) {
                        html += `<div class="cloud-files-item" onclick="app.loadCloudFiles('${escapedPath}')">
                            <span class="cloud-files-item-icon">${icon}</span>
                            <span class="cloud-files-item-name">${escapedName}</span>
                            <span class="cloud-files-item-size"></span>
                            <button class="cloud-files-item-download" onclick="event.stopPropagation();app.downloadFromCloud('${escapedPath}', true, '${escapedName}')">
                                <svg viewBox="0 0 24 24" width="12" height="12"><path fill="currentColor" d="M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z"/></svg>
                                下载
                            </button>
                        </div>`;
                    } else {
                        html += `<div class="cloud-files-item">
                            <span class="cloud-files-item-icon">${icon}</span>
                            <span class="cloud-files-item-name">${escapedName}</span>
                            <span class="cloud-files-item-size">${sizeStr}</span>
                            <button class="cloud-files-item-download" onclick="app.downloadFromCloud('${escapedPath}', false, '${escapedName}', ${e.size || 0})">
                                <svg viewBox="0 0 24 24" width="12" height="12"><path fill="currentColor" d="M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z"/></svg>
                                下载
                            </button>
                        </div>`;
                    }
                }
                html += '</div>';
            }
            area.innerHTML = html;
        } catch (e) {
            area.innerHTML = `<div class="empty-state" style="color:var(--color-error)">${e.message}</div>`;
        }
    },

    cloudFilesGoUp() {
        if (this._cloudFilesPath === '/') return;
        const parts = this._cloudFilesPath.split('/').filter(Boolean);
        parts.pop();
        this._cloudFilesPath = '/' + parts.join('/');
        this.loadCloudFiles();
    },

    getFileIcon(name) {
        const ext = name.split('.').pop().toLowerCase();
        if (['jpg','jpeg','png','gif','bmp','webp','svg','heic','raf','cr2','arw','dng','xmp'].includes(ext)) return '🖼️';
        if (['mp4','mkv','avi','mov','wmv','flv','rmvb'].includes(ext)) return '🎬';
        if (['mp3','flac','ape','wav','aac','ogg'].includes(ext)) return '🎵';
        if (['zip','rar','7z','tar','gz','bz2'].includes(ext)) return '📦';
        if (['pdf'].includes(ext)) return '📕';
        if (['doc','docx'].includes(ext)) return '📘';
        if (['xls','xlsx'].includes(ext)) return '📗';
        if (['ppt','pptx'].includes(ext)) return '📙';
        if (['txt','md','json','xml','csv','log'].includes(ext)) return '📃';
        return '📄';
    },

    async downloadFromCloud(remotePath, isDir, fileName, fileSize = 0) {
        const connId = this._cloudFilesConnId;
        if (!connId) { this.toast('请先选择连接', 'warning'); return; }
        try {
            await this.api('POST', '/api/downloads', {
                connection_id: connId,
                remote_path: remotePath,
                is_dir: isDir,
                file_name: fileName,
                file_size: fileSize,
            });
            this.toast(`已添加下载任务: ${fileName}`, 'success');
        } catch (e) {
            this.toast('下载失败: ' + e.message, 'error');
        }
    },

    // ---- Downloads View ----
    async loadDownloads() {
        try {
            const data = await this.api('GET', '/api/downloads');
            const downloads = data.downloads || [];
            const container = document.getElementById('downloads-list');
            if (downloads.length === 0) {
                container.innerHTML = '<div class="empty-state">暂无下载任务</div>';
                return;
            }
            const statusMap = {
                pending: { text: '等待中', badge: 'pending' },
                downloading: { text: '下载中', badge: 'downloading' },
                completed: { text: '已完成', badge: 'completed' },
                failed: { text: '失败', badge: 'failed' },
                cancelled: { text: '已取消', badge: 'cancelled' },
            };
            container.innerHTML = downloads.map(d => {
                const st = statusMap[d.status] || statusMap.pending;
                const pct = d.file_size > 0 ? Math.round((d.downloaded_bytes || 0) / d.file_size * 100) : 0;
                const icon = d.is_dir ? '📁' : this.getFileIcon(d.file_name);
                const connName = this.escape(d.connection_name || '');
                let footerLeft = '';
                if (d.status === 'downloading') {
                    footerLeft = `<span>${this.formatSize(d.downloaded_bytes || 0)} / ${this.formatSize(d.file_size || 0)}`;
                    if (d.total_files > 1) footerLeft += ` · ${d.processed_files || 0}/${d.total_files} 文件`;
                    footerLeft += `</span>`;
                    if (d.current_file) footerLeft += `<span style="margin-left:12px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:300px;">${this.escape(d.current_file)}</span>`;
                } else if (d.status === 'completed') {
                    footerLeft = `<span>✓ ${this.formatSize(d.file_size || 0)}`;
                    if (d.total_files > 1) footerLeft += ` · ${d.total_files} 文件`;
                    footerLeft += `</span>`;
                } else if (d.status === 'failed') {
                    footerLeft = `<span style="color:var(--color-error)">✗ ${this.escape(d.error_message || '下载失败')}</span>`;
                } else if (d.status === 'cancelled') {
                    footerLeft = `<span>已取消</span>`;
                } else {
                    footerLeft = `<span>${this.formatSize(d.file_size || 0)}</span>`;
                }

                let actions = '';
                if (d.status === 'downloading') {
                    actions = `<button class="btn btn-secondary btn-sm" onclick="app.cancelDownload(${d.id})">取消</button>`;
                }
                actions += `<button class="btn btn-danger btn-sm" onclick="app.deleteDownload(${d.id})">删除</button>`;

                const speedHtml = d.status === 'downloading' && d.speed > 0
                    ? `<span class="download-item-speed">${this.formatSpeed(d.speed)}</span>` : '';

                return `
                <div class="download-item">
                    <div class="download-item-header">
                        <div class="download-item-info">
                            <span class="download-item-icon">${icon}</span>
                            <span class="download-item-name">${this.escape(d.file_name)}</span>
                        </div>
                        <div class="download-item-status">
                            ${speedHtml}
                            <span class="download-status-badge ${st.badge}">${st.text}</span>
                        </div>
                        <div class="download-item-actions">${actions}</div>
                    </div>
                    <div class="download-progress-bar">
                        <div class="download-progress-fill ${st.badge}" style="width:${pct}%"></div>
                    </div>
                    <div class="download-item-footer">
                        <div style="display:flex;align-items:center;gap:8px;min-width:0;">
                            <span style="color:var(--text-muted)">${connName}</span>
                            ${footerLeft}
                        </div>
                        <span style="color:var(--text-muted)">${this.formatTime(d.created_at)}</span>
                    </div>
                </div>`;
            }).join('');
        } catch (e) {
            this.toast('加载下载任务失败: ' + e.message, 'error');
        }
    },

    async cancelDownload(id) {
        try {
            await this.api('POST', `/api/downloads/${id}/cancel`);
            this.toast('已取消下载', 'info');
            this.loadDownloads();
        } catch (e) { this.toast('取消失败: ' + e.message, 'error'); }
    },

    async deleteDownload(id) {
        if (!confirm('确定删除此下载记录？（已下载的文件不会被删除）')) return;
        try {
            await this.api('DELETE', `/api/downloads/${id}`);
            this.toast('已删除', 'success');
            this.loadDownloads();
        } catch (e) { this.toast('删除失败: ' + e.message, 'error'); }
    },

    // ---- Logs ----
    // sync = 每个文件一条的业务日志；runtime = 风控/断连/重试等运行告警
    _lastLogsHtml: '',
    _logTab: 'sync',

    switchLogTab(tab) {
        this._logTab = tab;
        const isRuntime = tab === 'runtime';
        document.getElementById('log-tab-sync')?.classList.toggle('active', !isRuntime);
        document.getElementById('log-tab-runtime')?.classList.toggle('active', isRuntime);
        const cat = document.getElementById('runtime-category');
        const raw = document.getElementById('btn-raw-log');
        if (cat) cat.style.display = isRuntime ? '' : 'none';
        if (raw) raw.style.display = isRuntime ? '' : 'none';
        this._lastLogsHtml = '';
        this.loadLogs();
    },

    async loadLogs(isAutoRefresh = false) {
        if (this._logTab === 'runtime') return this.loadRuntimeLogs(isAutoRefresh);
        if (!isAutoRefresh) this._updateRuntimeBadge();
        const container = document.getElementById('logs-container');
        if (!container) return;
        // Only show loading placeholder on manual load, not on auto-refresh
        if (!isAutoRefresh) {
            container.innerHTML = '<div class="empty-state">加载中...</div>';
        }
        try {
            const data = await this.api('GET', '/api/logs?limit=1000');
            const logs = data.logs || [];
            if (logs.length === 0) {
                this._lastLogsHtml = '';
                container.innerHTML = '<div class="empty-state">暂无日志</div>';
                return;
            }
            const html = logs.map(log => {
                const taskName = log.task_name ? this.escape(log.task_name) : `任务#${log.task_id}`;
                const actionClass = log.action || 'info';
                const actionLabels = {
                    upload: '上传', download: '下载',
                    delete_local: '删除本地', delete_remote: '删除远程',
                    skip: '跳过', mkdir_local: '创建目录', mkdir_remote: '创建远程目录',
                    error: '错误', info: '信息'
                };
                const actionLabel = actionLabels[log.action] || log.action;
                const detail = [log.file_path, log.detail].filter(Boolean).map(s => this.escape(s)).join(' ');
                return `
                    <div class="log-entry">
                        <span class="log-time">${this.formatTime(log.timestamp)}</span>
                        <span class="log-action ${actionClass}">${actionLabel}</span>
                        <span class="log-task">${taskName}</span>
                        <span class="log-detail">${detail}</span>
                    </div>`;
            }).join('');

            // Skip DOM update if content hasn't changed (prevents flicker on auto-refresh)
            if (isAutoRefresh && html === this._lastLogsHtml) return;

            // Preserve scroll position on auto-refresh; scroll to top on manual load
            const savedScroll = isAutoRefresh ? container.scrollTop : 0;
            container.innerHTML = html;
            this._lastLogsHtml = html;
            if (isAutoRefresh) {
                container.scrollTop = savedScroll;
            } else {
                container.scrollTop = 0;
            }
        } catch (e) {
            if (!isAutoRefresh) {
                container.innerHTML = `<div class="empty-state" style="color:#f38ba8">${e.message}</div>`;
            }
        }
    },

    async loadRuntimeLogs(isAutoRefresh = false) {
        const container = document.getElementById('logs-container');
        if (!container) return;
        if (!isAutoRefresh) container.innerHTML = '<div class="empty-state">加载中...</div>';
        try {
            const cat = document.getElementById('runtime-category')?.value || '';
            const data = await this.api('GET', `/api/logs/runtime?limit=500&category=${encodeURIComponent(cat)}`);
            const logs = data.logs || [];
            this._updateRuntimeBadge(data.total);
            if (logs.length === 0) {
                this._lastLogsHtml = '';
                container.innerHTML = '<div class="empty-state">暂无运行告警' + (cat ? '（当前分类）' : '') +
                    '<br><span style="color:var(--text-secondary);font-size:12px">这里会显示百度限流/风控、连接重置、重试退避、授权失效等异常</span></div>';
                return;
            }
            const html = logs.map(log => {
                const levelLabel = log.level === 'error' ? '错误' : '告警';
                const timespan = (log.first_at && log.last_at > log.first_at)
                    ? `${this.formatTime(log.first_at)} → ${this.formatTime(log.last_at)}` : '';
                const count = log.occurrences > 1
                    ? `<span class="rt-count" title="这段时间内累计发生次数">×${log.occurrences}</span>` : '';
                return `
                    <div class="log-entry runtime">
                        <span class="log-time" title="${this.escape(timespan)}">${this.formatTime(log.last_at)}</span>
                        <span class="rt-level ${this.escape(log.level)}">${levelLabel}</span>
                        <span class="rt-category">${this.escape(log.category)}</span>
                        <span class="rt-source">${this.escape(log.source)}</span>
                        ${count}
                        <span class="log-detail">${this.escape(log.message || '')}</span>
                    </div>`;
            }).join('');

            if (isAutoRefresh && html === this._lastLogsHtml) return;
            const savedScroll = isAutoRefresh ? container.scrollTop : 0;
            container.innerHTML = html;
            this._lastLogsHtml = html;
            container.scrollTop = savedScroll;
        } catch (e) {
            if (!isAutoRefresh) {
                container.innerHTML = `<div class="empty-state" style="color:#f38ba8">${this.escape(e.message)}</div>`;
            }
        }
    },

    async _updateRuntimeBadge(total) {
        const badge = document.getElementById('runtime-log-badge');
        if (!badge) return;
        if (total === undefined) {
            try {
                const d = await this.api('GET', '/api/logs/runtime?limit=1');
                total = d.total || 0;
            } catch (e) { return; }
        }
        badge.textContent = total > 99 ? '99+' : String(total);
        badge.style.display = total ? '' : 'none';
    },

    openRawLog() {
        // 完整文件日志，含 INFO 与 traceback；浏览器里可直接 Ctrl+F 搜
        window.open('/api/logs/file/baudusync.log?tail=800', '_blank', 'noopener');
    },

    async clearAllLogs() {
        const isRuntime = this._logTab === 'runtime';
        const label = isRuntime ? '运行告警' : '同步日志';
        if (!confirm(`确定清除所有${label}？此操作不可撤销。`)) return;
        try {
            await this.api('DELETE', isRuntime ? '/api/logs/runtime' : '/api/logs');
            this.toast(`${label}已清除`, 'success');
            this.loadLogs();
        } catch (e) {
            this.toast('清除失败: ' + e.message, 'error');
        }
    },

    // ---- Sync records (per-file transfer history) ----
    _records: [],
    _recordsTotal: 0,
    _recordsLoading: false,
    _recordsQuery: '',
    _recordsAction: '',
    _recordsTask: '',
    _recordsStatus: '',
    _recordsSearchTimer: null,

    openRecords() {
        this._records = [];
        this._recordsTotal = 0;
        this._recordsQuery = '';
        this._recordsAction = '';
        this._recordsTask = '';
        this._recordsStatus = '';
        ['records-search', 'records-filter', 'records-task', 'records-status'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.value = '';
        });
        this.openModal('modal-records');
        this._bindRecordsScroll();
        this.loadRecords(true);
    },

    // Bound once: openRecords() runs every time the panel is opened, and a
    // listener added per open would fire the "load more" N times.
    _bindRecordsScroll() {
        const list = document.getElementById('records-list');
        if (!list || list.dataset.scrollBound === '1') return;
        list.dataset.scrollBound = '1';
        list.addEventListener('scroll', () => {
            if (this._recordsLoading) return;
            if (this._records.length >= this._recordsTotal) return;
            if (list.scrollTop + list.clientHeight >= list.scrollHeight - 240) {
                this.loadRecords(false);
            }
        });
    },

    async loadRecords(reset) {
        if (this._recordsLoading) return;
        const list = document.getElementById('records-list');
        this._recordsLoading = true;
        if (reset) {
            this._records = [];
            this._recordsTotal = 0;
            if (list) list.innerHTML = '<div class="empty-state">加载中...</div>';
        }
        try {
            const params = new URLSearchParams({
                limit: 60, offset: reset ? 0 : this._records.length
            });
            if (this._recordsAction) params.set('action', this._recordsAction);
            if (this._recordsTask) params.set('task_id', this._recordsTask);
            if (this._recordsStatus) params.set('status', this._recordsStatus);
            if (this._recordsQuery) params.set('q', this._recordsQuery);
            const data = await this.api('GET', '/api/records?' + params.toString());
            const rows = data.records || [];
            this._records = reset ? rows : this._records.concat(rows);
            this._recordsTotal = data.total || 0;
            this.renderRecords(data);
        } catch (e) {
            if (list) {
                list.innerHTML = `<div class="empty-state" style="color:var(--color-error)">${this.escape(e.message)}</div>`;
            }
        } finally {
            this._recordsLoading = false;
        }
    },

    reloadRecords() {
        const filter = document.getElementById('records-filter');
        const task = document.getElementById('records-task');
        const status = document.getElementById('records-status');
        this._recordsAction = filter ? filter.value : '';
        this._recordsTask = task ? task.value : '';
        this._recordsStatus = status ? status.value : '';
        this.loadRecords(true);
    },

    onRecordsSearch() {
        clearTimeout(this._recordsSearchTimer);
        this._recordsSearchTimer = setTimeout(() => {
            const el = document.getElementById('records-search');
            this._recordsQuery = el ? el.value.trim() : '';
            this.loadRecords(true);
        }, 280);
    },

    async clearRecords() {
        if (!confirm('确定清空同步记录？只删除这份历史清单，不会动本地或云端文件。')) return;
        try {
            await this.api('DELETE', '/api/records');
            this.toast('同步记录已清空', 'success');
            this.loadRecords(true);
        } catch (e) {
            this.toast('清空失败: ' + e.message, 'error');
        }
    },

    _recordIcon(cls) {
        const paths = {
            up: 'M9 16h6v-6h4l-7-7-7 7h4v6zm-4 2h14v2H5v-2z',
            down: 'M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z',
            del: 'M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z'
        };
        return `<svg viewBox="0 0 24 24" width="14" height="14"><path fill="currentColor" d="${paths[cls]}"/></svg>`;
    },

    _dayLabel(ts) {
        const d = new Date(ts * 1000);
        const startOf = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
        const days = Math.round((startOf(new Date()) - startOf(d)) / 86400000);
        if (days === 0) return '今天';
        if (days === 1) return '昨天';
        const md = `${d.getMonth() + 1}月${d.getDate()}日`;
        return d.getFullYear() === new Date().getFullYear()
            ? md : `${d.getFullYear()}年${md}`;
    },

    /* Elapsed seconds → 「12.3s」/「1m05s」. Under ten seconds one decimal is
       useful (a 3.2s file and a 9.7s file feel different); above that the
       decimal is noise. */
    _formatDuration(sec) {
        const s = Number(sec) || 0;
        if (s <= 0) return '';
        if (s < 10) return `${s.toFixed(1)}s`;
        if (s < 60) return `${Math.round(s)}s`;
        const m = Math.floor(s / 60);
        const rest = Math.round(s % 60);
        return `${m}m${String(rest).padStart(2, '0')}s`;
    },

    _renderRecordRow(r) {
        const action = r.action || '';
        const isDelete = action.indexOf('delete') === 0;
        const cls = isDelete ? 'del' : (action === 'upload' ? 'up' : 'down');
        const label = isDelete ? '删除' : (action === 'upload' ? '上传' : '下载');
        // upload / delete_remote start on the local side; download /
        // delete_local start on the cloud side.
        const localFirst = action === 'upload' || action === 'delete_remote';
        const cloud = this.escape(r.connection || '云端');
        const leftSide = localFirst ? '本地' : cloud;
        const rightSide = localFirst ? cloud : '本地';
        const leftPath = localFirst ? r.source : r.target;
        const rightPath = localFirst ? r.target : r.source;
        const failed = r.status === 'failed';
        const skipped = r.status === 'skipped';
        const statusCls = failed ? 'rec-failed' : (skipped ? 'rec-skipped' : 'rec-ok');
        const d = new Date((r.created_at || 0) * 1000);
        const pad = (n) => String(n).padStart(2, '0');
        const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
        const taskName = this.escape(r.task_name || `任务#${r.task_id}`);
        const size = r.file_size ? this.formatSize(r.file_size) : '';
        const durText = this._formatDuration(r.duration);

        return `
            <div class="rec-item ${statusCls}" onclick="this.classList.toggle('expanded')">
                <div class="rec-icon rec-icon-${cls}">${this._recordIcon(cls)}</div>
                <div class="rec-main">
                    <div class="rec-line1">
                        <span class="rec-name" title="${this.escape(r.file_name)}">${this.escape(r.file_name || '(未命名)')}</span>
                        ${size ? `<span class="rec-size">${size}</span>` : ''}
                    </div>
                    <div class="rec-line2">
                        <span class="rec-end">
                            <span class="rec-side">${leftSide}</span>
                            <span class="rec-path" title="${this.escape(leftPath)}">${this.escape(leftPath)}</span>
                        </span>
                        <span class="rec-arrow">→</span>
                        <span class="rec-end">
                            <span class="rec-side">${rightSide}</span>
                            <span class="rec-path" title="${this.escape(rightPath)}">${this.escape(rightPath)}</span>
                        </span>
                    </div>
                    <div class="rec-line3">
                        <span class="rec-tag rec-tag-${cls}">${label}</span>
                        <span>${time}</span>
                        <span class="rec-sep">·</span>
                        <span class="rec-task">${taskName}</span>
                        ${failed ? `<span class="rec-fail" title="${this.escape(r.error || '')}">失败${(r.retry_count || 0) > 0 ? ` ×${(r.retry_count || 0) + 1}` : ''}</span>`
                                 : (skipped ? `<span class="rec-skip" title="${this.escape(r.error || '')}">已跳过</span>`
                                            : `<span class="rec-status-ok">成功</span>`)}
                        ${durText ? `<span class="rec-dur">· 用时 ${durText}</span>` : ''}
                    </div>
                </div>
                <div class="rec-actions">
                    ${failed || skipped ? `<button class="rec-retry" title="清除失败/跳过状态并立即重试"
                        onclick="event.stopPropagation(); app.retryRecord(${r.task_id}, ${r.id}, this)">重试</button>` : ''}
                    <button class="rec-del" title="删除这条记录（只删历史，不动文件）"
                        onclick="event.stopPropagation(); app.deleteRecord(${r.id}, this)">
                        <svg viewBox="0 0 24 24" width="12" height="12"><path fill="currentColor" d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>
                    </button>
                </div>
            </div>`;
    },

    renderRecords(data) {
        const list = document.getElementById('records-list');
        if (!list) return;
        const stats = data.stats || {};
        const byAction = stats.by_action || {};
        const summary = document.getElementById('records-summary');
        if (summary) {
            const parts = [`共 ${stats.total || 0} 条`];
            if (byAction.upload) parts.push(`上传 ${byAction.upload}`);
            if (byAction.download) parts.push(`下载 ${byAction.download}`);
            if (byAction.delete) parts.push(`删除 ${byAction.delete}`);
            if (stats.failed) parts.push(`其中失败 ${stats.failed}`);
            if (stats.skipped) parts.push(`已跳过 ${stats.skipped}`);
            summary.textContent = parts.join(' · ');
        }

        // "Retry all" only makes sense when there is something to retry; keep
        // it visible but disabled otherwise so the toolbar layout is stable.
        const retryAllBtn = document.getElementById('records-retry-all');
        if (retryAllBtn) {
            const n = (stats.failed || 0) + (stats.skipped || 0);
            retryAllBtn.disabled = n === 0;
            retryAllBtn.title = n
                ? `重试全部失败/跳过的 ${n} 条记录`
                : '没有失败或跳过的记录';
        }

        const taskSel = document.getElementById('records-task');
        if (taskSel) {
            const opts = ['<option value="">全部任务</option>'];
            (stats.tasks || []).forEach(t => {
                const name = this.escape(t.task_name || `任务#${t.task_id}`);
                opts.push(`<option value="${t.task_id}">${name} (${t.n})</option>`);
            });
            taskSel.innerHTML = opts.join('');
            taskSel.value = this._recordsTask;
        }

        if (this._records.length === 0) {
            const filtered = this._recordsQuery || this._recordsAction || this._recordsTask;
            list.innerHTML = `<div class="empty-state">${filtered ? '没有匹配的记录' : '暂无同步记录'}</div>`;
            return;
        }

        const html = [];
        let lastDay = '';
        this._records.forEach(r => {
            const day = this._dayLabel(r.created_at);
            if (day !== lastDay) {
                html.push(`<div class="rec-day">${this.escape(day)}</div>`);
                lastDay = day;
            }
            html.push(this._renderRecordRow(r));
        });

        if (this._records.length < this._recordsTotal) {
            html.push(`<button class="records-more" id="records-more"
                onclick="app.loadRecords(false)">
                加载更多（${this._records.length}/${this._recordsTotal}）</button>`);
        } else if (this._recordsTotal > 20) {
            html.push(`<div class="records-end">已显示全部 ${this._recordsTotal} 条</div>`);
        }
        list.innerHTML = html.join('');
    },

    // ---- Progress Polling ----
    startProgressPolling() {
        if (this.progressTimer) clearTimeout(this.progressTimer);
        // 切到后台就停掉轮询。以前标签页被最小化一整天，每秒三个请求照发不误，
        // 这些字节都会算进出口流量；切回来时立刻补一次，用户感知不到停顿。
        if (!this._pollVisibilityBound) {
            this._pollVisibilityBound = true;
            document.addEventListener('visibilitychange', () => {
                if (document.visibilityState === 'visible' && this.progressTimer === null) {
                    this._pollTick();
                }
            });
        }
        this.progressTimer = setTimeout(() => this._pollTick(), 1000);
    },

    async _pollTick() {
        if (document.visibilityState === 'hidden') {
            // 挂起：不排下一次，等 visibilitychange 唤醒
            this.progressTimer = null;
            return;
        }
        if (this.currentView === 'dashboard') {
            await this.loadDashboard();
        } else if (this.currentView === 'tasks') {
            await this.loadTasks();
        } else if (this.currentView === 'downloads') {
            this.loadDownloads();
        } else if (this.currentView === 'logs') {
            this.loadLogs(true);
        } else if (this.currentView === 'settings') {
            this.refreshSettingsActiveCounts();
        }
        // Adaptive interval: 1s when sync running (smooth speed/progress),
        // 3s when idle (less noise)
        const hasRunning = (this.tasks || []).some(t => t.is_running);
        const interval = hasRunning ? 1000 : 3000;
        this.progressTimer = setTimeout(() => this._pollTick(), interval);
    },

    async refreshSettingsActiveCounts() {
        try {
            const info = await this.api('GET', '/api/system/info');
            const setText = (id, v) => { const el = document.getElementById(id); if (el && v !== undefined && v !== null) el.textContent = String(v); };
            setText('settings-info-active', info.active_tasks);
            setText('settings-info-downloads', info.active_downloads);
        } catch (e) {}
    },

    // ---- Modal Helpers ----
    openModal(id) {
        document.getElementById(id).style.display = 'flex';
    },

    closeModal(id) {
        document.getElementById(id).style.display = 'none';
        if (id === 'modal-connection' && this.poll115Timer) {
            clearInterval(this.poll115Timer);
            this.poll115Timer = null;
        }
    },

    // ---- Init ----
    async loadAll() {
        await this.loadDashboard();
    }
};

const app = App;
App.init();
