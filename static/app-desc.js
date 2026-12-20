/* =====================================================================
 * 应用说明词典 · OpsPulse
 *
 * 由 index.html 在【登录成功后】动态加载（webapp.py 的 /static/* 需要登录才能访问，
 * 所以词典不能放在登录页里依赖加载）。文件缺失时页面照常工作，只是说明显示为“未收录”。
 *
 * 每条字段：
 *   n  显示名称
 *   c  分类，见 APP_DESC_CATS；sys（系统基础服务）与 cloud（云厂商组件）在“应用”页签默认折叠
 *   k  关键字（小写）：先与名称完全比对；不中再做“边界匹配”（关键字前后不是英文字母），
 *      多条命中时取最长的关键字。例：lvm2-monitor 不会被当成 monitor，php-fpm-74 命中 php-fpm
 *   x  只做完全比对的关键字（可选），用于 bt、user 这类太短、容易误匹配的名字
 *   d  中文说明
 *
 * 匹配前名称会转小写，并去掉 .service / .socket 等后缀和 @ 后的实例名（getty@tty1 → getty）。
 * 新增或修改说明：按格式增删条目即可，无需改 index.html。
 * ===================================================================== */

window.APP_DESC_CATS = {
  web:   'Web / 反向代理',
  db:    '数据库 / 缓存 / 消息',
  ctr:   '容器',
  rt:    '运行时 / 应用',
  sec:   '安全 / 远程访问',
  net:   '网络 / VPN',
  ops:   '运维 / 调度',
  mon:   '监控',
  mail:  '邮件',
  file:  '文件 / 存储',
  cloud: '云厂商组件',
  sys:   '系统基础服务',
};

window.APP_DESC = [
  /* ---------- Web / 反向代理 ---------- */
  {n:'Nginx', c:'web', k:['nginx','openresty','tengine'], d:'高性能 Web 服务器 / 反向代理，负责站点托管、HTTPS 终止与请求转发（OpenResty、Tengine 为其发行版）。'},
  {n:'Apache httpd', c:'web', k:['httpd','apache2','apache'], d:'Apache HTTP 服务器，提供网页服务与反向代理。'},
  {n:'Caddy', c:'web', k:['caddy'], d:'可自动申请 HTTPS 证书的 Web 服务器 / 反向代理。'},
  {n:'HAProxy', c:'web', k:['haproxy'], d:'TCP / HTTP 负载均衡与反向代理。'},
  {n:'Traefik', c:'web', k:['traefik'], d:'云原生反向代理，常与 Docker 配合按容器标签自动路由。'},

  /* ---------- 数据库 / 缓存 / 消息 ---------- */
  {n:'MySQL', c:'db', k:['mysql','mysqld','mysql-server'], d:'关系型数据库，存储结构化业务数据，默认端口 3306。'},
  {n:'MariaDB', c:'db', k:['mariadb','mariadbd'], d:'MySQL 的开源分支，协议兼容，默认端口 3306。'},
  {n:'PostgreSQL', c:'db', k:['postgres','postgresql'], d:'功能完整的开源关系型数据库，默认端口 5432。'},
  {n:'Redis', c:'db', k:['redis','redis-server','redis-sentinel'], d:'内存键值数据库，常用作缓存、会话存储与消息队列，默认端口 6379。'},
  {n:'MongoDB', c:'db', k:['mongod','mongodb','mongo'], d:'文档型 NoSQL 数据库，默认端口 27017。'},
  {n:'Memcached', c:'db', k:['memcached'], d:'内存缓存服务，默认端口 11211。'},
  {n:'Elasticsearch / OpenSearch', c:'db', k:['elasticsearch','opensearch'], d:'分布式搜索与分析引擎，常用于日志检索，默认端口 9200。'},
  {n:'ClickHouse', c:'db', k:['clickhouse','clickhouse-server'], d:'列式分析型数据库，适合大规模日志与统计查询。'},
  {n:'InfluxDB', c:'db', k:['influxdb','influxd'], d:'时序数据库，常用于存储监控指标。'},
  {n:'etcd', c:'db', k:['etcd'], d:'分布式键值存储，常用于 Kubernetes 等系统的配置与服务发现。'},
  {n:'RabbitMQ', c:'db', k:['rabbitmq','rabbitmq-server'], d:'消息队列中间件（AMQP），用于服务间异步通信。'},
  {n:'Kafka', c:'db', k:['kafka'], d:'分布式消息流平台，用于高吞吐的日志与事件传输。'},
  {n:'ZooKeeper', c:'db', k:['zookeeper'], d:'分布式协调服务，常与 Kafka 等配合使用。'},

  /* ---------- 容器 ---------- */
  {n:'Docker', c:'ctr', k:['docker','dockerd'], d:'Docker 引擎：管理镜像与容器的创建、启停和网络。'},
  {n:'docker-proxy', c:'ctr', k:['docker-proxy'], d:'Docker 端口映射进程，把宿主机端口转发到容器。'},
  {n:'containerd', c:'ctr', k:['containerd','containerd-shim'], d:'Docker / Kubernetes 底层的容器运行时，管理容器生命周期。'},
  {n:'Podman', c:'ctr', k:['podman'], d:'无守护进程的容器引擎，命令与 Docker 兼容。'},
  {n:'kubelet', c:'ctr', k:['kubelet'], d:'Kubernetes 节点代理，负责在本机拉起和维护 Pod。'},
  {n:'K3s', c:'ctr', k:['k3s','k3s-agent'], d:'轻量级 Kubernetes 发行版。'},
  {n:'LXD / LXC', c:'ctr', k:['lxd','lxc','lxcfs'], d:'系统容器 / 虚拟机管理器（lxcfs 为容器提供隔离的 /proc 视图）。'},
  {n:'Portainer', c:'ctr', k:['portainer'], d:'Docker / Kubernetes 的 Web 管理界面。'},
  {n:'Watchtower', c:'ctr', k:['watchtower'], d:'自动检测并更新运行中容器的镜像。'},

  /* ---------- 运行时 / 应用 ---------- */
  {n:'Node.js', c:'rt', k:['node','nodejs'], d:'JavaScript 运行时，常用来运行 Web 后端或前端构建。'},
  {n:'PM2', c:'rt', k:['pm2'], d:'Node.js 进程管理器，负责守护、自动重启与日志。'},
  {n:'Java', c:'rt', k:['java'], d:'JVM 运行时，常运行 Spring Boot、Tomcat 等后端服务。'},
  {n:'Tomcat', c:'rt', k:['tomcat'], d:'Java Web 应用服务器（Servlet 容器）。'},
  {n:'Python', c:'rt', k:['python','python3'], d:'Python 运行时，常用于运维脚本、采集器与后台服务。'},
  {n:'Python Web 服务器', c:'rt', k:['gunicorn','uwsgi','uvicorn'], d:'Gunicorn / uWSGI / Uvicorn：运行 Python Web 应用，通常位于 Nginx 之后。'},
  {n:'PHP-FPM', c:'rt', k:['php-fpm'], d:'PHP FastCGI 进程管理器，配合 Nginx 运行 PHP 站点（宝塔环境常见 php-fpm-74 等多版本并存）。'},
  {n:'PHP', c:'rt', k:['php'], d:'PHP 服务端脚本运行时，常用于 Web 站点（如 WordPress）。'},
  {n:'.NET', c:'rt', k:['dotnet'], d:'.NET 运行时，运行 ASP.NET Core 等应用。'},

  /* ---------- 安全 / 远程访问 ---------- */
  {n:'OpenSSH', c:'sec', k:['sshd','ssh','openssh-server'], d:'加密远程登录（SSH）与文件传输（SFTP）服务，是服务器远程管理入口。'},
  {n:'firewalld', c:'sec', k:['firewalld'], d:'CentOS / RHEL 的防火墙管理服务，控制端口的进出访问。'},
  {n:'UFW', c:'sec', k:['ufw'], d:'Ubuntu 的简化防火墙管理工具。'},
  {n:'iptables', c:'sec', k:['iptables','ip6tables','netfilter-persistent','iptables-persistent'], d:'Linux 内核包过滤规则的加载 / 持久化服务。'},
  {n:'nftables', c:'sec', k:['nftables'], d:'新一代 Linux 防火墙规则框架。'},
  {n:'Fail2ban', c:'sec', k:['fail2ban','fail2ban-server'], d:'扫描登录日志，自动封禁多次登录失败（暴力破解）的来源 IP。'},
  {n:'ClamAV', c:'sec', k:['clamav','clamav-daemon','clamd','clamav-freshclam','freshclam'], d:'开源杀毒引擎及病毒库更新服务。'},
  {n:'xrdp', c:'sec', k:['xrdp','xrdp-sesman'], d:'RDP 远程桌面服务，可用 Windows“远程桌面连接”登录。'},
  {n:'GNOME 远程桌面', c:'sec', k:['gnome-remote-desktop'], d:'GNOME 桌面自带的远程桌面服务（RDP / VNC）。'},
  {n:'RustDesk', c:'sec', k:['rustdesk','hbbs','hbbr'], d:'开源远程桌面；hbbs / hbbr 为自建的 ID / 中继服务器。'},
  {n:'TeamViewer', c:'sec', k:['teamviewerd','teamviewer'], d:'第三方远程控制软件的后台服务。'},
  {n:'AnyDesk', c:'sec', k:['anydesk'], d:'第三方远程控制软件的后台服务。'},

  /* ---------- 网络 / VPN ---------- */
  {n:'Tailscale', c:'net', k:['tailscaled','tailscale'], d:'基于 WireGuard 的组网 VPN，让没有公网 IP 的设备之间也能加密直连。'},
  {n:'Tailscale DERP 中继', c:'net', k:['derper'], d:'自建的 Tailscale DERP 中继服务，设备之间无法直连时由它转发流量。'},
  {n:'Headscale', c:'net', k:['headscale'], d:'Tailscale 控制服务器的开源自建实现。'},
  {n:'WireGuard', c:'net', k:['wg-quick','wireguard'], d:'内核级 VPN 隧道（服务名形如 wg-quick@wg0）。'},
  {n:'OpenVPN', c:'net', k:['openvpn','openvpn-server','openvpn-client'], d:'SSL VPN 服务端 / 客户端。'},
  {n:'strongSwan', c:'net', k:['strongswan','strongswan-starter','ipsec'], d:'IPsec VPN 服务。'},
  {n:'ocserv', c:'net', k:['ocserv'], d:'Cisco AnyConnect 兼容的 SSL VPN 服务端，用于远程接入。'},
  {n:'frp', c:'net', k:['frps','frpc','frp'], d:'内网穿透工具：frps 是公网服务端，frpc 是内网客户端，把内网服务映射到公网。'},
  {n:'ZeroTier', c:'net', k:['zerotier-one','zerotier'], d:'虚拟局域网组网服务。'},
  {n:'Cloudflare Tunnel', c:'net', k:['cloudflared'], d:'Cloudflare 隧道客户端，无需开放入站端口即可对外发布服务。'},
  {n:'Squid', c:'net', k:['squid'], d:'HTTP 缓存代理服务器。'},
  {n:'dnsmasq', c:'net', k:['dnsmasq'], d:'轻量 DNS 缓存 / DHCP 服务。'},
  {n:'BIND', c:'net', k:['named','bind9'], d:'权威 / 递归 DNS 服务器。'},

  /* ---------- 运维 / 调度 ---------- */
  {n:'cron', c:'ops', k:['cron','crond','anacron'], d:'定时任务调度器，按设定周期执行维护脚本（如证书续期、备份）。'},
  {n:'atd', c:'ops', k:['atd'], d:'一次性定时任务服务（at 命令）。'},
  {n:'Supervisor', c:'ops', k:['supervisor','supervisord'], d:'进程管理工具，守护业务进程并在退出时自动重启。'},
  {n:'宝塔面板', c:'ops', k:['bt-panel','bt-task','btpanel'], x:['bt'], d:'服务器运维面板（BT-Panel 主进程、BT-Task 任务进程），管理站点、数据库、证书与防火墙。'},
  {n:'1Panel', c:'ops', x:['1panel'], d:'开源 Linux 服务器运维面板。'},
  {n:'acme.sh', c:'ops', k:['acme.sh','acme'], d:'ACME 客户端，自动申请与续期 Let’s Encrypt 等 SSL 证书。'},
  {n:'Certbot', c:'ops', k:['certbot'], d:'Let’s Encrypt 官方的证书申请与续期工具。'},
  {n:'Webmin', c:'ops', k:['webmin'], d:'Web 版系统管理面板。'},
  {n:'Jenkins', c:'ops', k:['jenkins'], d:'持续集成 / 持续交付（CI/CD）服务。'},
  {n:'GitLab', c:'ops', k:['gitlab','gitlab-runsvdir'], d:'自建 Git 代码托管平台（Omnibus 安装方式下由 gitlab-runsvdir 托管各组件）。'},
  {n:'GitLab Runner', c:'ops', k:['gitlab-runner'], d:'执行 GitLab CI 流水线任务的代理。'},
  {n:'Gitea', c:'ops', k:['gitea'], d:'轻量的自建 Git 代码托管服务。'},

  /* ---------- 监控 ---------- */
  {n:'本监控平台 · 采集器', c:'mon', k:['opspulse-collector'], d:'本监控平台的采集器（collector.py）：按设置的采集周期（默认 120 秒）经 SSH 采集各服务器状态并写入 SQLite。'},
  {n:'本监控平台 · Web 服务', c:'mon', k:['opspulse-webapp'], d:'本监控平台的 Web 服务（webapp.py）：提供登录与 /api 接口，由 Nginx 反向代理。'},
  {n:'Prometheus', c:'mon', k:['prometheus'], d:'指标采集与告警系统。'},
  {n:'Alertmanager', c:'mon', k:['alertmanager','prometheus-alertmanager'], d:'Prometheus 的告警路由与通知组件。'},
  {n:'Node Exporter', c:'mon', k:['node_exporter','node-exporter','prometheus-node-exporter'], d:'向 Prometheus 暴露主机 CPU / 内存 / 磁盘等指标，默认端口 9100。'},
  {n:'Grafana', c:'mon', k:['grafana','grafana-server'], d:'监控数据可视化面板。'},
  {n:'Zabbix', c:'mon', k:['zabbix','zabbix-agent','zabbix-agent2','zabbix-server'], d:'企业级监控系统（Server / Agent）。'},
  {n:'Netdata', c:'mon', k:['netdata'], d:'实时性能监控面板。'},
  {n:'Uptime Kuma', c:'mon', k:['uptime-kuma'], d:'自建的站点 / 端口可用性监控。'},
  {n:'Telegraf', c:'mon', k:['telegraf'], d:'指标采集代理，常写入 InfluxDB。'},
  {n:'Loki / Promtail', c:'mon', k:['loki','promtail'], d:'Grafana Loki 日志存储（Loki）与日志收集（Promtail）。'},
  {n:'vnStat', c:'mon', k:['vnstat','vnstatd'], d:'网卡流量统计服务。'},

  /* ---------- 邮件 ---------- */
  {n:'Postfix', c:'mail', k:['postfix'], d:'邮件传输代理（MTA），负责发送 / 中转邮件；CentOS 默认安装，通常只监听本机 25 端口。'},
  {n:'Dovecot', c:'mail', k:['dovecot'], d:'IMAP / POP3 收信服务。'},
  {n:'Exim', c:'mail', k:['exim','exim4'], d:'邮件传输代理（MTA）。'},
  {n:'Sendmail', c:'mail', k:['sendmail'], d:'传统的邮件传输代理。'},

  /* ---------- 文件 / 存储 ---------- */
  {n:'vsftpd', c:'file', k:['vsftpd'], d:'FTP 服务。'},
  {n:'Pure-FTPd', c:'file', k:['pure-ftpd'], d:'FTP 服务（宝塔面板默认的 FTP 组件）。'},
  {n:'ProFTPD', c:'file', k:['proftpd'], d:'FTP 服务。'},
  {n:'Samba', c:'file', k:['smbd','nmbd','smb','nmb','samba'], d:'Windows 文件共享（SMB）服务。'},
  {n:'NFS', c:'file', k:['nfs-server','nfs-mountd','nfs-kernel-server'], d:'NFS 网络文件共享服务。'},
  {n:'rsync', c:'file', k:['rsync','rsyncd'], d:'文件同步 / 备份服务。'},
  {n:'Syncthing', c:'file', k:['syncthing'], d:'点对点文件同步。'},
  {n:'MinIO', c:'file', k:['minio'], d:'兼容 S3 的对象存储服务。'},
  {n:'AList', c:'file', k:['alist'], d:'多网盘文件列表 / WebDAV 程序。'},

  /* ---------- 云厂商组件（默认折叠） ---------- */
  {n:'腾讯云自动化助手', c:'cloud', k:['tat_agent','tat-agent'], d:'腾讯云自动化助手（TAT）客户端，用于在控制台远程执行命令。'},
  {n:'腾讯云主机安全', c:'cloud', k:['ydservice','ydlive','yunjing'], d:'腾讯云主机安全（原“云镜”）客户端，负责入侵检测与漏洞扫描。'},
  {n:'腾讯云云监控', c:'cloud', k:['barad_agent','sgagent'], d:'腾讯云云监控组件，向控制台上报 CPU / 内存等监控数据。'},
  {n:'阿里云云助手', c:'cloud', k:['aliyun-service','assist_daemon'], x:['aliyun'], d:'阿里云云助手客户端，用于在控制台远程执行命令与运维。'},
  {n:'阿里云云安全中心', c:'cloud', k:['aegis','aliyundun','aliyundunupdate','aliyundunmonitor'], d:'阿里云云安全中心（原“安骑士”）客户端。'},
  {n:'阿里云云监控', c:'cloud', k:['cloudmonitor'], d:'阿里云云监控插件，上报主机监控数据。'},
  {n:'QEMU Guest Agent', c:'cloud', k:['qemu-guest-agent','qemu-ga'], d:'虚拟机来宾代理，供云平台执行关机、快照一致性等操作。'},
  {n:'cloud-init', c:'cloud', k:['cloud-init','cloud-config','cloud-final'], d:'云主机首次启动初始化（主机名、密钥、网络等）。'},
  {n:'VMware Tools', c:'cloud', k:['vmtoolsd','open-vm-tools'], d:'VMware 虚拟机工具。'},

  /* ---------- 系统基础服务（默认折叠） ---------- */
  {n:'systemd', c:'sys', x:['systemd','init'], d:'系统与服务管理器（PID 1），负责启动和守护所有服务。'},
  {n:'systemd-journald', c:'sys', k:['systemd-journald'], d:'系统日志服务，收集内核与各服务日志（用 journalctl 查看）。'},
  {n:'systemd-logind', c:'sys', k:['systemd-logind'], d:'管理用户登录会话、电源键与锁屏。'},
  {n:'systemd-udevd', c:'sys', k:['systemd-udevd','udevd'], d:'设备管理器，处理硬件插拔事件。'},
  {n:'systemd-resolved', c:'sys', k:['systemd-resolved'], d:'本地 DNS 解析缓存服务（127.0.0.53）。'},
  {n:'systemd-networkd', c:'sys', k:['systemd-networkd','networkd-dispatcher'], d:'systemd 的网络配置服务。'},
  {n:'systemd-timesyncd', c:'sys', k:['systemd-timesyncd'], d:'轻量 NTP 时间同步客户端。'},
  {n:'systemd-oomd', c:'sys', k:['systemd-oomd'], d:'内存压力过高时提前结束进程，避免系统卡死。'},
  {n:'chrony', c:'sys', k:['chronyd','chrony'], d:'NTP 时间同步服务，校准系统时钟。'},
  {n:'ntpd', c:'sys', k:['ntpd','ntp','ntpsec'], d:'NTP 时间同步服务。'},
  {n:'D-Bus', c:'sys', k:['dbus','dbus-broker','dbus-daemon'], d:'进程间通信总线，系统服务之间靠它交换消息。'},
  {n:'polkit', c:'sys', k:['polkit','polkitd'], d:'权限授权服务，决定普通用户能否执行特权操作。'},
  {n:'rsyslog', c:'sys', k:['rsyslog','rsyslogd'], d:'系统日志写入与转发服务（/var/log/messages 等）。'},
  {n:'NetworkManager', c:'sys', k:['networkmanager','networkmanager-dispatcher'], d:'Linux 网络配置管理服务。'},
  {n:'networking', c:'sys', k:['networking'], d:'Debian / Ubuntu 传统的网络接口配置服务（ifupdown）。'},
  {n:'irqbalance', c:'sys', k:['irqbalance'], d:'把硬件中断分摊到多个 CPU 核，提升多核性能。'},
  {n:'tuned', c:'sys', k:['tuned'], d:'按使用场景自动调整内核性能参数（CentOS / RHEL）。'},
  {n:'LVM', c:'sys', k:['lvm2-monitor','lvm2-lvmetad','lvmetad','lvm2'], d:'LVM 逻辑卷的监控 / 元数据缓存服务。'},
  {n:'multipathd', c:'sys', k:['multipathd'], d:'多路径存储设备管理。'},
  {n:'mdmonitor', c:'sys', k:['mdmonitor','mdadm'], d:'软 RAID（mdadm）状态监控。'},
  {n:'getty', c:'sys', k:['getty','serial-getty','autovt'], d:'本地 / 串口控制台的登录终端（getty@tty1 等）。'},
  {n:'snapd', c:'sys', k:['snapd'], d:'Ubuntu Snap 软件包管理服务。'},
  {n:'unattended-upgrades', c:'sys', k:['unattended-upgrades'], d:'Ubuntu 自动安装安全更新。'},
  {n:'PackageKit', c:'sys', k:['packagekit','packagekitd'], d:'后台软件包管理服务。'},
  {n:'auditd', c:'sys', k:['auditd'], d:'Linux 审计日志服务，记录安全相关的系统调用。'},
  {n:'AppArmor', c:'sys', k:['apparmor'], d:'Ubuntu 的强制访问控制（MAC）安全模块。'},
  {n:'用户 systemd 实例', c:'sys', x:['user','user-runtime-dir'], d:'用户登录后为该用户启动的 systemd 实例（user@UID）。'},
  {n:'kdump', c:'sys', k:['kdump','kdump-tools'], d:'内核崩溃转储服务，系统崩溃时保存现场供排查。'},
  {n:'smartd', c:'sys', k:['smartd','smartmontools'], d:'硬盘 S.M.A.R.T. 健康监测。'},
  {n:'ABRT', c:'sys', k:['abrtd','abrt-oops','abrt-xorg','abrt-ccpp','abrt-vmcore'], d:'CentOS 自动错误报告工具，收集程序崩溃信息。'},
  {n:'sysstat', c:'sys', k:['sysstat'], d:'系统性能统计（sar）数据采集。'},
  {n:'熵补充服务', c:'sys', k:['rngd','rng-tools','haveged'], d:'为系统补充随机数熵，保障加密操作性能。'},
  {n:'acpid', c:'sys', k:['acpid'], d:'电源 / ACPI 事件处理服务。'},
  {n:'iscsid', c:'sys', k:['iscsid'], d:'iSCSI 存储发起端服务。'},
  {n:'gssproxy', c:'sys', k:['gssproxy'], d:'Kerberos / GSSAPI 凭据代理（NFS 等使用）。'},
  {n:'rpcbind', c:'sys', k:['rpcbind'], d:'RPC 端口映射服务（NFS 依赖，默认端口 111；未使用 NFS 时可评估关闭）。'},
  {n:'mcelog', c:'sys', k:['mcelog'], d:'记录 CPU / 内存硬件错误（MCE）。'},
  {n:'accounts-daemon', c:'sys', k:['accounts-daemon'], d:'桌面环境的用户账户信息服务。'},
  {n:'Avahi', c:'sys', k:['avahi-daemon'], d:'局域网 mDNS / 零配置发现服务（.local 主机名）。'},
  {n:'蓝牙', c:'sys', k:['bluetooth','bluetoothd'], d:'蓝牙服务。'},
  {n:'CUPS 打印', c:'sys', k:['cups','cups-browsed','cupsd'], d:'打印服务。'},
  {n:'图形登录界面', c:'sys', k:['gdm','gdm3','lightdm','sddm'], d:'显示管理器，提供图形登录界面。'},
  {n:'ModemManager', c:'sys', k:['modemmanager'], d:'移动宽带（4G / 5G 调制解调器）管理服务。'},
  {n:'电源 / 温控管理', c:'sys', k:['power-profiles-daemon','thermald','upower','tlp'], d:'电源模式、CPU 温控与电池信息服务。'},
  {n:'udisks2', c:'sys', k:['udisks2'], d:'磁盘挂载管理服务（桌面自动挂载 U 盘等）。'},
  {n:'wpa_supplicant', c:'sys', k:['wpa_supplicant'], d:'无线网络（Wi-Fi）认证服务。'},
  {n:'colord', c:'sys', k:['colord'], d:'显示器 / 打印机色彩管理服务。'},
  {n:'崩溃上报', c:'sys', k:['kerneloops','whoopsie','apport'], d:'程序 / 内核崩溃信息的收集与上报（Ubuntu）。'},
  {n:'rtkit-daemon', c:'sys', k:['rtkit-daemon'], d:'为音频等程序分配实时调度优先级。'},
  {n:'switcheroo-control', c:'sys', k:['switcheroo-control'], d:'双显卡切换服务。'},
  {n:'fwupd', c:'sys', k:['fwupd'], d:'设备固件更新服务。'},
  {n:'Ubuntu Pro 客户端', c:'sys', k:['ubuntu-advantage','ua-reboot-cmds'], d:'Ubuntu Pro 订阅服务客户端。'},
  {n:'内核线程', c:'sys', k:['kworker','ksoftirqd','kswapd','kthreadd','rcu_sched','rcu_preempt','migration','jbd2','kcompactd','khugepaged'], d:'Linux 内核线程，由内核自动调度，一般无需处理；持续高占用时再排查磁盘 I/O、内存或中断。'},
  {n:'ps 命令', c:'sys', x:['ps'], d:'采集器执行的 ps 命令本身，出现在进程排行里属正常现象。'},
  {n:'Shell', c:'sys', x:['bash','sh','dash','zsh'], d:'命令行解释器，通常是登录会话或正在执行的脚本。'},
];
