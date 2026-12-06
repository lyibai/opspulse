'use strict';
/* =====================================================================
 * v2.17 登录方式（管理员，“告警与通知”设置页下方）
 *   通用：站点地址、出站代理、第三方登录后的二次验证、按邮箱自动绑定
 *   第三方账号：Google / Microsoft（个人）/ Microsoft 365 / Apple / 微信 / 支付宝
 *   企业单点登录：SAML 2.0（Entra ID、ADFS、Okta 等）
 *   域账号：AD / LDAP（LDAPS、StartTLS、组映射角色、自动开通）
 *   RADIUS：PAP + Message-Authenticator，支持验证码挑战
 * 密钥只写不读：留空保持原值，页面只显示“已设置”。
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const A = {tab: 'general', d: null, host: null};
const TABS = [['general', '通用'], ['oauth', '第三方账号'], ['saml', '企业单点登录（SAML）'], ['ldap', '域账号（AD / LDAP）'], ['radius', 'RADIUS']];
const OAUTH = ['google', 'microsoft', 'm365', 'apple', 'wechat', 'alipay'];
const PNAME = {google:'Google', microsoft:'Microsoft（个人账号）', m365:'Microsoft 365 / Entra ID（工作或学校账号）', apple:'Apple',
  wechat:'微信（网站扫码登录）', alipay:'支付宝', saml:'企业单点登录（SAML 2.0）'};
const FIELD = {client_id:['Client ID（应用程序 ID）'], client_secret:['Client Secret（客户端密钥）', 'secret'],
  tenant:['租户', '', '租户 ID 或域名（如 unisonenergy.com.au）；留空 = 任何组织的工作账号都可以绑定'],
  team_id:['Team ID'], key_id:['Key ID'], private_key:['私钥', 'secret-multi'], app_id:['App ID（应用 ID）'],
  app_secret:['AppSecret', 'secret'], alipay_public_key:['支付宝公钥（可选，用于校验应答签名）', 'secret-multi']};
const GUIDE = {
  google: ['在 Google Cloud Console → API 和服务 → 凭据 创建“OAuth 客户端 ID”（类型：Web 应用），把下面的回调地址填到“已获授权的重定向 URI”。OAuth 同意屏幕选“外部”并发布。',
    'In Google Cloud Console → APIs & Services → Credentials, create an OAuth client ID (type: Web application) and add the callback URL below under "Authorised redirect URIs". Set the OAuth consent screen to External and publish it.'],
  microsoft: ['在 Microsoft Entra 管理中心 → 应用注册 → 新注册，支持的账户类型选“仅个人 Microsoft 帐户”，重定向 URI 选 Web 并填下面的地址；再到“证书和密码”新建客户端密码。',
    'In the Microsoft Entra admin centre → App registrations → New registration, choose "Personal Microsoft accounts only", add the address below as a Web redirect URI, then create a client secret under "Certificates & secrets".'],
  m365: ['在 Microsoft Entra 管理中心 → 应用注册 → 新注册，支持的账户类型选“仅此组织目录中的帐户”（单租户，推荐），重定向 URI 选 Web 并填下面的地址；在“证书和密码”新建客户端密码；租户填目录（租户）ID。',
    'In the Microsoft Entra admin centre → App registrations → New registration, choose "Accounts in this organisational directory only" (single tenant, recommended), add the address below as a Web redirect URI, create a client secret under "Certificates & secrets", and enter the directory (tenant) ID as the tenant.'],
  apple: ['需要 Apple Developer 账号：在 Identifiers → Services IDs 新建（这个 ID 就是 Client ID），勾选 Sign in with Apple，配置域名和下面的 Return URL；在 Keys 新建勾选 Sign in with Apple 的密钥，下载 .p8 文件，把文件内容粘贴到私钥。回调地址必须是 https 域名。',
    'Requires an Apple Developer account: create a Services ID under Identifiers (it is the Client ID), enable Sign in with Apple and configure the domain and the Return URL below; under Keys create a key with Sign in with Apple, download the .p8 file and paste its content as the private key. The callback must be an https domain.'],
  wechat: ['需要微信开放平台已认证的“网站应用”；“授权回调域”只填域名（不含 https:// 和路径）。电脑上显示二维码，用手机微信扫码确认；在手机浏览器里打开时同样显示二维码。',
    'Requires a verified "Website application" on the WeChat Open Platform; the authorised callback domain is the domain only (no https:// or path). A QR code is shown and confirmed with WeChat on a phone; mobile browsers also show the QR code.'],
  alipay: ['在支付宝开放平台创建网页 / 移动应用，开通“获取会员信息”；开发设置里接口加签方式选“密钥 · RSA2”，把应用私钥粘贴到这里，把支付宝公钥粘贴到下方；授权回调地址填下面的地址。',
    'On the Alipay Open Platform create a web / mobile app and enable "Get member information"; in the development settings choose key signing (RSA2), paste the app private key here and the Alipay public key below, and set the authorisation callback to the address below.'],
};
const L = () => (window.I18N && window.I18N.lang) || 'zh';
const tt = (zh, en) => L() === 'en' ? en : zh;

function authFail(e){ if(e instanceof M.AuthError){ M.handleError(e); return true; } return false; }
function copy(t){ if(navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(t).then(()=>M.toast('已复制')); else M.toast(t); }

async function render(parent){
  let host = parent.querySelector('#authSec');
  if(!host){ host = document.createElement('div'); host.className = 'section'; host.id = 'authSec'; parent.appendChild(host); }
  A.host = host;
  try{ A.d = await M.api('/api/admin/auth'); }catch(e){ if(!authFail(e)) host.innerHTML = `<div class="callout danger">${esc(e.message)}</div>`; return; }
  host.innerHTML = `<div class="section-head"><h2>登录方式</h2></div>
    <div class="callout" data-i18n-skip>${esc(tt('除了用户名和密码，还可以用第三方账号、企业单点登录（SAML）、域账号（AD / LDAP）或 RADIUS 登录。第三方账号只能登录已绑定的平台账号（在“个人设置 → 第三方账号”中绑定，或开启按邮箱自动绑定）；域账号和 RADIUS 在“账号管理”里按账号指定，也可以按域组自动开通。AI 助手也能帮你配置（密钥在确认对话框里填写，不经过 AI）。',
      'Besides user name and password, people can sign in with external accounts, enterprise single sign-on (SAML), domain accounts (AD / LDAP) or RADIUS. External accounts only sign in to platform accounts they are bound to (bound under "My account → External accounts", or automatically by e-mail when enabled); domain and RADIUS sign-in is set per account under "Accounts", or accounts can be created automatically from domain groups. The AI assistant can configure this too (secrets are entered in the approval dialog and never reach the AI).'))}</div>
    <div class="seg auth-tabs" role="tablist">${TABS.map(t=>`<button type="button" data-atab="${t[0]}" class="${A.tab === t[0] ? 'active' : ''}">${t[1]}</button>`).join('')}</div>
    <div class="panel panel-pad auth-body" id="authBody"></div>`;
  host.querySelector('.auth-tabs').addEventListener('click', e=>{
    const b = e.target.closest('[data-atab]'); if(!b) return;
    A.tab = b.dataset.atab; host.querySelectorAll('[data-atab]').forEach(x=>x.classList.toggle('active', x === b)); body();
  });
  body();
}

function input(id, v, ph, extra){ return `<input class="input" id="${id}" value="${esc(v == null ? '' : v)}" placeholder="${esc(ph || '')}" ${extra || ''} spellcheck="false" data-i18n-skip>`; }
function check(id, on, label){ return `<label class="check"><input type="checkbox" id="${id}" ${on ? 'checked' : ''}> ${label}</label>`; }
function urlRow(label, url){ return `<div class="field"><label>${label}</label><div class="keybox"><input class="input mono" readonly value="${esc(url)}" data-i18n-skip><button class="btn" type="button" data-copy="${esc(url)}">复制</button></div></div>`; }
function result(id){ return `<div class="auth-result" id="${id}" role="status"></div>`; }
function showResult(id, r){ const el = A.host.querySelector('#' + id); el.className = 'auth-result ' + (r.ok ? 'ok' : 'err'); el.textContent = r.message; }

function body(){
  const el = A.host.querySelector('#authBody'), d = A.d, s = d.sso;
  if(A.tab === 'general'){
    const counts = Object.keys(d.bound || {}).map(k=>`${esc(k)} ${d.bound[k]}`).join(', ') || tt('暂无', 'none');
    el.innerHTML = `
      <div class="field"><label for="ag_base">站点地址（对外访问地址）</label>${input('ag_base', s.base_url, s.callback_base)}
        <span class="hint" data-i18n-skip>${esc(tt('用于生成回调地址。留空 = 按当前访问的域名（' + s.callback_base + '）。经反向代理或有多个域名时请填写。', 'Used for the callback URLs. Blank = the address currently in use (' + s.callback_base + '). Fill it in behind a reverse proxy or with several domain names.'))}</span></div>
      <div class="field"><label for="ag_proxy">出站代理（可选）</label>${input('ag_proxy', s.proxy, 'http://10.0.0.1:3128')}
        <span class="hint">服务器连不上 Google / Apple / Microsoft 时填写（如国内服务器）。只用于访问身份提供方。</span></div>
      <div class="field"><label>第三方账号 / SAML 登录后</label><div class="radio-row">
        <label><input type="radio" name="ag_mfa" value="require" ${s.mfa !== 'skip' ? 'checked' : ''}> 仍要平台二次验证（推荐）</label>
        <label><input type="radio" name="ag_mfa" value="skip" ${s.mfa === 'skip' ? 'checked' : ''}> 不再要求验证码</label></div>
        <span class="hint" data-i18n-skip>${esc(tt('当前平台二次验证策略：', 'Current platform two-step policy: ') + ({all: tt('所有账号必须', 'required for all'), admins: tt('管理员必须', 'required for administrators'), optional: tt('自愿开启', 'optional'), off: tt('关闭', 'off')}[d.mfa_policy] || d.mfa_policy) + tt('。选“不再要求”时，策略要求但还没设置二次验证的账号仍须先设置。', '. With "No code", accounts that the policy requires to enrol but have not yet enrolled must still enrol first.'))}</span></div>
      ${check('ag_auto', s.auto_link, '按邮箱自动绑定：身份提供方确认过的邮箱与某个平台账号的邮箱完全一致（且唯一）时，自动绑定并登录')}
      <p class="hint" style="margin:-4px 0 12px 26px">只对 Google、Apple、SAML 和固定租户的 Microsoft 365 生效；个人 Microsoft 账号、微信、支付宝不提供可信邮箱，只能手动绑定。账号邮箱在“账号管理”里填写。</p>
      <p class="muted" style="font-size:12.5px" data-i18n-skip>${tt('已绑定的第三方账号：', 'Bound external accounts: ')}${counts}${tt('。账号登录方式：', '. Account sign-in sources: ')}${Object.keys(d.sources || {}).map(k=>`${esc({local: tt('本地密码', 'local password'), ldap: tt('域账号', 'domain'), radius:'RADIUS'}[k] || k)} ${d.sources[k]}`).join(', ')}</p>
      <div class="form-err" id="ag_err"></div><button class="btn primary" type="button" id="ag_save">保存</button>`;
    el.querySelector('#ag_save').addEventListener('click', ()=>save({sso: {base_url: val('#ag_base'), proxy: val('#ag_proxy'),
      mfa: el.querySelector('input[name=ag_mfa]:checked').value, auto_link: el.querySelector('#ag_auto').checked}}, '#ag_err'));
  }
  else if(A.tab === 'oauth'){
    el.innerHTML = OAUTH.map(p=>{
      const c = s.providers[p];
      return `<details class="auth-prov" ${c.enabled ? 'open' : ''}><summary><b>${esc(PNAME[p])}</b>
          ${c.enabled ? (c.configured ? '<span class="badge ok">已启用</span>' : '<span class="badge warn">缺少设置</span>') : '<span class="badge muted">未启用</span>'}</summary>
        <div class="auth-prov-body">
          <p class="hint" data-i18n-skip>${esc(tt(GUIDE[p][0], GUIDE[p][1]))}</p>
          ${urlRow(p === 'wechat' ? '回调地址（授权回调域填其中的域名）' : '回调地址（重定向 URI）', c.callback)}
          ${check('ap_' + p + '_on', c.enabled, '在登录页显示这个登录按钮')}
          ${Object.keys(c).filter(k=>FIELD[k] || (FIELD[k.replace(/_set$/, '')] && k.endsWith('_set'))).map(k=>k.endsWith('_set') ? k.replace(/_set$/, '') : k)
            .filter((k, i, a)=>a.indexOf(k) === i).map(k=>fieldHtml(p, k, c)).join('')}
          <div class="form-err" id="ap_${p}_err"></div>
          <div class="btn-group"><button class="btn primary" type="button" data-psave="${p}">保存</button>
            <button class="btn" type="button" data-ptest="${p}">测试连通</button></div>${result('ap_' + p + '_res')}
        </div></details>`;
    }).join('');
    el.querySelectorAll('[data-psave]').forEach(b=>b.addEventListener('click', ()=>{
      const p = b.dataset.psave, c = s.providers[p], out = {enabled: el.querySelector(`#ap_${p}_on`).checked};
      Object.keys(FIELD).forEach(k=>{
        const x = el.querySelector(`#ap_${p}_${k}`); if(!x) return;
        if(FIELD[k][1] && FIELD[k][1].startsWith('secret')){
          if(x.value.trim()) out[k] = x.value.trim();
          const clr = el.querySelector(`#ap_${p}_${k}_clr`); if(clr && clr.checked) out[k + '_clear'] = true;
        }else out[k] = x.value.trim();
      });
      save({sso: {providers: {[p]: out}}}, `#ap_${p}_err`);
    }));
    el.querySelectorAll('[data-ptest]').forEach(b=>b.addEventListener('click', ()=>test({kind: 'provider', provider: b.dataset.ptest}, `ap_${b.dataset.ptest}_res`, b)));
  }
  else if(A.tab === 'saml'){
    const c = s.providers.saml;
    el.innerHTML = `
      <p class="hint">适用于 Microsoft Entra ID（企业应用 → 新建 → 非库应用 → 单一登录 → SAML）、ADFS、Okta、Google Workspace 等。先把下面的 SP 信息填到 IdP，再把 IdP 的元数据粘贴到这里。IdP 上请关闭断言加密、保持断言签名（默认如此）。</p>
      ${urlRow('SP 标识（Entity ID / 标识符）', c.sp_entity_id || c.sp_entity_default)}
      ${urlRow('断言消费地址（ACS / 回复 URL）', c.callback)}
      ${urlRow('SP 元数据', c.metadata_url)}
      ${check('as_on', c.enabled, '在登录页显示企业单点登录按钮')}
      <div class="field"><label for="as_label">按钮文字</label>${input('as_label', c.label, '企业单点登录', 'maxlength="30"')}</div>
      <div class="field"><label for="as_md">IdP 元数据 XML（粘贴后自动填写下面三项）</label>
        <textarea class="input mono" id="as_md" rows="4" placeholder="<EntityDescriptor …>…</EntityDescriptor>" spellcheck="false"></textarea>
        <span class="hint">Entra ID：在 SAML 页面“SAML 证书”中下载“联合元数据 XML”。</span></div>
      <div class="field"><label for="as_eid">IdP 标识（Entity ID / Issuer）</label>${input('as_eid', c.idp_entity_id, 'https://sts.windows.net/<租户ID>/')}</div>
      <div class="field"><label for="as_sso">IdP 登录地址（HTTP-Redirect）</label>${input('as_sso', c.idp_sso_url, 'https://login.microsoftonline.com/<租户ID>/saml2')}</div>
      <div class="field"><label for="as_cert">IdP 签名证书（PEM，可放两张用于证书轮换）</label>
        <textarea class="input mono" id="as_cert" rows="4" spellcheck="false" data-i18n-skip>${esc(c.idp_cert)}</textarea></div>
      <details><summary class="muted">高级</summary>
        <div class="field" style="margin-top:10px"><label for="as_spid">自定义 SP 标识</label>${input('as_spid', c.sp_entity_id, c.sp_entity_default)}<span class="hint">留空用默认值；改了要同步改 IdP</span></div>
        <div class="field"><label for="as_email">邮箱属性名</label>${input('as_email', c.email_attr, '自动识别常见属性')}</div></details>
      <div class="form-err" id="as_err"></div>
      <div class="btn-group"><button class="btn primary" type="button" id="as_save">保存</button><button class="btn" type="button" id="as_test">测试连通</button></div>${result('as_res')}`;
    el.querySelector('#as_save').addEventListener('click', ()=>save({sso: {providers: {saml: {enabled: el.querySelector('#as_on').checked,
      label: val('#as_label'), idp_metadata: val('#as_md'), idp_entity_id: val('#as_eid'), idp_sso_url: val('#as_sso'),
      idp_cert: val('#as_cert'), sp_entity_id: val('#as_spid'), email_attr: val('#as_email')}}}}, '#as_err'));
    el.querySelector('#as_test').addEventListener('click', e=>test({kind: 'provider', provider: 'saml'}, 'as_res', e.currentTarget));
  }
  else if(A.tab === 'ldap'){
    const c = d.ldap;
    el.innerHTML = `
      ${check('al_on', c.enabled, '启用域账号登录')}
      <div class="row2"><div class="field"><label for="al_srv">域控制器</label>${input('al_srv', c.servers, 'dc01.corp.example.com dc02.corp.example.com')}
          <span class="hint">多台用空格分隔，按顺序尝试；可写 主机:端口</span></div>
        <div class="field"><label for="al_sec">连接方式</label><select class="input" id="al_sec">
          ${[['ldaps', 'LDAPS（636，推荐）'], ['starttls', 'StartTLS（389）'], ['plain', '明文 LDAP（仅测试环境）']].map(o=>`<option value="${o[0]}" ${c.security === o[0] ? 'selected' : ''}>${o[1]}</option>`).join('')}</select></div></div>
      <div class="callout warn" id="al_plainwarn" ${c.security === 'plain' ? '' : 'hidden'}>明文 LDAP 会在网络上明文传输域密码，只能用于测试环境。</div>
      ${check('al_verify', c.verify_tls, '校验域控制器证书（推荐）')}
      <div class="field"><label for="al_ca">企业 CA 根证书（PEM，可选）</label><textarea class="input mono" id="al_ca" rows="3" spellcheck="false" data-i18n-skip>${esc(c.ca_cert)}</textarea>
        <span class="hint">域控制器证书由内部 AD CS 签发时，把根证书粘贴到这里</span></div>
      <div class="field"><label for="al_base">搜索起点（Base DN）</label>${input('al_base', c.base_dn, 'DC=corp,DC=example,DC=com')}</div>
      <div class="row2"><div class="field"><label for="al_bind">服务账号（只读即可）</label>${input('al_bind', c.bind_dn, 'CN=svc-monitor,OU=Service,DC=corp,DC=example,DC=com 或 svc-monitor@corp.example.com')}</div>
        <div class="field"><label for="al_bpw">服务账号密码</label><input class="input" id="al_bpw" type="password" autocomplete="new-password" placeholder="${c.bind_password_set ? tt('已设置，留空保持不变', 'Set; leave blank to keep') : ''}"></div></div>
      <div class="row2"><div class="field"><label for="al_attr">登录名属性</label><select class="input" id="al_attr">
          ${['sAMAccountName', 'userPrincipalName', 'uid', 'mail'].map(o=>`<option ${c.login_attr === o ? 'selected' : ''}>${o}</option>`).join('')}</select>
          <span class="hint">AD 用 sAMAccountName（也接受 user@domain 形式）；OpenLDAP 用 uid</span></div>
        <div class="field"><label for="al_upn">UPN 后缀（没有服务账号时）</label>${input('al_upn', c.upn_suffix, 'corp.example.com')}</div></div>
      <div class="row2"><div class="field"><label for="al_adm">管理员组（DN）</label>${input('al_adm', c.admin_group, 'CN=Monitor-Admins,OU=Groups,DC=corp,DC=example,DC=com')}</div>
        <div class="field"><label for="al_view">只读组（DN）</label>${input('al_view', c.viewer_group, 'CN=Monitor-Viewers,OU=Groups,DC=corp,DC=example,DC=com')}</div></div>
      <p class="hint" style="margin-top:-6px">填写组后，只有组成员（含嵌套组）能用域账号登录，并按组决定角色。</p>
      ${check('al_auto', c.auto_create, '组成员第一次登录时自动开通平台账号')}
      ${check('al_sync', c.sync_role, '每次登录按组同步角色（不在任何组时拒绝登录）')}
      <div class="row2"><div class="field"><label>域账号登录后</label><div class="radio-row">
          <label><input type="radio" name="al_mfa" value="require" ${c.mfa !== 'skip' ? 'checked' : ''}> 仍要平台二次验证</label>
          <label><input type="radio" name="al_mfa" value="skip" ${c.mfa === 'skip' ? 'checked' : ''}> 不要求</label></div></div>
        <div class="field"><label for="al_to">超时（秒）</label><input class="input" id="al_to" type="number" min="2" max="30" value="${c.timeout}"></div></div>
      <div class="form-err" id="al_err"></div>
      <div class="btn-group"><button class="btn primary" type="button" id="al_save">保存</button></div>
      <div class="auth-test"><b>测试</b><div class="row2"><div class="field">${input('al_tu', '', '域用户名')}</div>
        <div class="field"><input class="input" id="al_tp" type="password" autocomplete="new-password" placeholder="密码（可选；不填只查找用户和组）"></div></div>
        <button class="btn" type="button" id="al_test">测试</button>${result('al_res')}</div>`;
    el.querySelector('#al_sec').addEventListener('change', e=>{ el.querySelector('#al_plainwarn').hidden = e.target.value !== 'plain'; });
    el.querySelector('#al_save').addEventListener('click', ()=>{
      const o = {enabled: ck('#al_on'), servers: val('#al_srv'), security: val('#al_sec'), verify_tls: ck('#al_verify'), ca_cert: val('#al_ca'),
        base_dn: val('#al_base'), bind_dn: val('#al_bind'), login_attr: val('#al_attr'), upn_suffix: val('#al_upn'),
        admin_group: val('#al_adm'), viewer_group: val('#al_view'), auto_create: ck('#al_auto'), sync_role: ck('#al_sync'),
        mfa: el.querySelector('input[name=al_mfa]:checked').value, timeout: +val('#al_to') || 8};
      if(val('#al_bpw')) o.bind_password = val('#al_bpw');
      save({ldap: o}, '#al_err');
    });
    el.querySelector('#al_test').addEventListener('click', e=>{ const b = {kind: 'ldap', username: val('#al_tu')}; if(val('#al_tp')) b.password = val('#al_tp');
      el.querySelector('#al_tp').value = ''; test(b, 'al_res', e.currentTarget); });
  }
  else if(A.tab === 'radius'){
    const c = d.radius;
    el.innerHTML = `
      ${check('ar_on', c.enabled, '启用 RADIUS 登录')}
      <div class="row2"><div class="field"><label for="ar_srv">RADIUS 服务器</label>${input('ar_srv', c.servers, '10.0.0.10 10.0.0.11:1812')}
          <span class="hint">主、备用空格分隔，默认端口 1812（UDP）。在 RADIUS 服务器上把本平台服务器的 IP 加为客户端。</span></div>
        <div class="field"><label for="ar_sec">共享密钥</label><input class="input" id="ar_sec" type="password" autocomplete="new-password" placeholder="${c.secret_set ? tt('已设置，留空保持不变', 'Set; leave blank to keep') : ''}"></div></div>
      <div class="row2"><div class="field"><label for="ar_nas">NAS 标识</label>${input('ar_nas', c.nas_id, 'monitor')}</div>
        <div class="field"><label for="ar_to">超时（秒）</label><input class="input" id="ar_to" type="number" min="1" max="30" value="${c.timeout}"></div></div>
      ${check('ar_ma', c.require_ma, '要求应答带 Message-Authenticator（防 BlastRADIUS 攻击，推荐；只有很老的服务器需要关闭）')}
      <div class="field"><label>RADIUS 登录后</label><div class="radio-row">
        <label><input type="radio" name="ar_mfa" value="require" ${c.mfa !== 'skip' ? 'checked' : ''}> 仍要平台二次验证</label>
        <label><input type="radio" name="ar_mfa" value="skip" ${c.mfa === 'skip' ? 'checked' : ''}> 不要求（RADIUS 已校验动态口令时）</label></div></div>
      <p class="hint">RADIUS 要求输入验证码（Access-Challenge，例如 FortiToken、短信）时，登录页会自动出现输入框。哪些账号用 RADIUS 登录，在“账号管理”里设置。</p>
      <div class="form-err" id="ar_err"></div><button class="btn primary" type="button" id="ar_save">保存</button>
      <div class="auth-test"><b>测试</b><div class="row2"><div class="field">${input('ar_tu', '', '用户名')}</div>
        <div class="field"><input class="input" id="ar_tp" type="password" autocomplete="new-password" placeholder="密码"></div></div>
        <button class="btn" type="button" id="ar_test">测试</button>${result('ar_res')}</div>`;
    el.querySelector('#ar_save').addEventListener('click', ()=>{
      const o = {enabled: ck('#ar_on'), servers: val('#ar_srv'), nas_id: val('#ar_nas'), timeout: +val('#ar_to') || 5,
        require_ma: ck('#ar_ma'), mfa: el.querySelector('input[name=ar_mfa]:checked').value};
      if(val('#ar_sec')) o.secret = val('#ar_sec');
      save({radius: o}, '#ar_err');
    });
    el.querySelector('#ar_test').addEventListener('click', e=>{ const b = {kind: 'radius', username: val('#ar_tu'), password: val('#ar_tp')};
      el.querySelector('#ar_tp').value = ''; test(b, 'ar_res', e.currentTarget); });
  }
  el.querySelectorAll('[data-copy]').forEach(b=>b.addEventListener('click', ()=>copy(b.dataset.copy)));
}
function fieldHtml(p, k, c){
  const f = FIELD[k], id = `ap_${p}_${k}`;
  if(f[1] && f[1].startsWith('secret')){
    const set = c[k + '_set'];
    const ctl = f[1] === 'secret-multi' ? `<textarea class="input mono" id="${id}" rows="3" spellcheck="false" placeholder="${set ? tt('已设置，留空保持不变', 'Set; leave blank to keep') : tt('粘贴 PEM 或 Base64 内容', 'Paste PEM or Base64 content')}"></textarea>`
      : `<input class="input" id="${id}" type="password" autocomplete="new-password" placeholder="${set ? tt('已设置，留空保持不变', 'Set; leave blank to keep') : ''}">`;
    return `<div class="field"><label for="${id}">${f[0]}</label>${ctl}${set && k === 'alipay_public_key' ? `<label class="check"><input type="checkbox" id="${id}_clr"> 清除</label>` : ''}</div>`;
  }
  return `<div class="field"><label for="${id}">${f[0]}</label>${input(id, c[k], '')}${f[2] ? `<span class="hint">${f[2]}</span>` : ''}</div>`;
}
function val(sel){ const x = A.host.querySelector(sel); return x ? x.value.trim() : ''; }
function ck(sel){ const x = A.host.querySelector(sel); return !!(x && x.checked); }
async function save(payload, errSel){
  const err = A.host.querySelector(errSel); err.textContent = '';
  try{ A.d = await M.api('/api/admin/auth', payload); M.toast('已保存'); body(); }
  catch(e){ if(!authFail(e)) err.textContent = e.message; }
}
async function test(payload, resId, btn){
  btn.disabled = true; const el = A.host.querySelector('#' + resId); el.className = 'auth-result'; el.textContent = '测试中…';
  try{ showResult(resId, await M.api('/api/admin/auth/test', payload)); }
  catch(e){ if(!authFail(e)) showResult(resId, {ok: false, message: e.message}); }
  finally{ btn.disabled = false; }
}
window.AuthCfg = {render};
})();
