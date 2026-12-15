/* 界面风格：页面加载前先套用上次的风格，避免闪一下深色。真正的选择在 app.js 里按账号 / 平台默认决定。 */
(function(){ try{ var t = localStorage.getItem('ui_theme'); if(t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t); }catch(e){} })();
