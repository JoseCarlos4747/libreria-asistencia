function verificarSesion(rolEsperado) {
    const token = localStorage.getItem('token');
    const usuario = JSON.parse(localStorage.getItem('usuario') || 'null');
    if (!token || !usuario || usuario.Rol !== rolEsperado) {
        logout();
        return null;
    }
    return usuario;
}

function getHeadersAuth() {
    return {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${localStorage.getItem('token')}`
    };
}

function escaparHTML(texto) {
    return String(texto || '').replace(/[&<>"']/g, m => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
}

function validarNombreReal(nombre) {
    const limpio = String(nombre || '').trim().replace(/\s+/g, ' ');
    const palabras = limpio.split(' ');
    if (palabras.length < 2 || palabras.length > 5) {
        return 'Ingresa al menos un nombre y un apellido reales (ej. Juan Pérez).';
    }
    for (const p of palabras) {
        if (!/^[a-zA-ZáéíóúÁÉÍÓÚñÑüÜ]{2,25}$/.test(p)) {
            return 'Cada nombre o apellido debe tener entre 2 y 25 letras.';
        }
        if (!/[aeiouáéíóúAEIOUÁÉÍÓÚ]/.test(p) || /([a-zA-ZáéíóúÁÉÍÓÚñÑ])\1{2,}/i.test(p) || /[^aeiouáéíóúAEIOUÁÉÍÓÚ]{5,}/i.test(p)) {
            return 'El nombre ingresado no parece válido. Evita combinaciones aleatorias de letras.';
        }
    }
    return null;
}

function validarCorreoPermitido(correo) {
    const limpio = String(correo || '').trim().toLowerCase();
    const dominiosValidos = ['gmail.com', 'continental.edu.pe', 'hotmail.com', 'outlook.com', 'libreriauni.com'];
    const partes = limpio.split('@');
    if (partes.length !== 2 || !partes[0] || !/^[a-z0-9._-]+$/.test(partes[0]) || !dominiosValidos.includes(partes[1])) {
        return 'Usa un correo válido (@gmail.com, @continental.edu.pe, @hotmail.com, @outlook.com o @libreriauni.com).';
    }
    return null;
}

function aplicarTemaInstantaneo(esOscuro) {
    if (esOscuro) {
        document.documentElement.setAttribute('data-theme', 'dark');
        document.body.setAttribute('data-theme', 'dark');
        localStorage.setItem('tema', 'dark');
    } else {
        document.documentElement.removeAttribute('data-theme');
        document.body.removeAttribute('data-theme');
        localStorage.setItem('tema', 'light');
    }
}

function inicializarTema() {
    const esOscuro = localStorage.getItem('tema') === 'dark';
    aplicarTemaInstantaneo(esOscuro);
    const sw = document.getElementById('switchTema');
    if (sw) sw.checked = esOscuro;
}

function logout() {
    localStorage.removeItem('token');
    localStorage.removeItem('usuario');
    window.location.href = 'login.html';
}