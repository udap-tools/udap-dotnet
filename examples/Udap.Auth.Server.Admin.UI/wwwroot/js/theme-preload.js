// Runs before first paint: colour the page in the theme it will open in, so nothing flashes.
// The storage key is FluentUI's own: its theme service keeps the light or dark choice there.
(function () {
    try {
        var saved = JSON.parse(localStorage.getItem('fluentui-blazor:theme-settings') || 'null');
        var mode = saved && saved.mode;
        var dark = mode === 'dark' || (mode !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
        var root = document.documentElement;
        root.style.backgroundColor = dark ? '#0b1220' : '#f3f4f8';
        root.style.colorScheme = dark ? 'dark' : 'light';
        // FluentUI marks a dark page's body and leaves a light one's bare; look.css goes by the same mark.
        var mark = function () { if (dark && document.body) document.body.dataset.theme = 'dark'; };
        if (document.body) mark(); else document.addEventListener('DOMContentLoaded', mark);
    } catch (e) { }
})();
