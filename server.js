const express = require('express');
const sql = require('mssql');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));

app.use(express.static(path.join(__dirname, 'public')));

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

const JWT_SECRET = process.env.JWT_SECRET || 'LibreriaUni_ClaveSecreta_JWT_2026!';

const config = {
    server: 'LibreriaUniDB.mssql.somee.com',
    database: 'LibreriaUniDB',
    user: 'JosS_47_SQLLogin_1',
    password: 'Libreria2026!',
    options: { encrypt: false, trustServerCertificate: true }
};

function esNombreReal(nombre) {
    const palabras = String(nombre || '').trim().replace(/\s+/g, ' ').split(' ');
    if (palabras.length < 2 || palabras.length > 5) return false;
    return palabras.every(p =>
        /^[a-zA-ZáéíóúÁÉÍÓÚñÑüÜ]{2,25}$/.test(p) &&
        /[aeiouáéíóúAEIOUÁÉÍÓÚ]/.test(p) &&
        !/([a-zA-ZáéíóúÁÉÍÓÚñÑ])\1{2,}/i.test(p) &&
        !/[^aeiouáéíóúAEIOUÁÉÍÓÚ]{5,}/i.test(p)
    );
}

function esCorreoPermitido(correo) {
    const dominiosValidos = ['gmail.com', 'continental.edu.pe', 'hotmail.com', 'outlook.com', 'libreriauni.com'];
    const partes = String(correo || '').trim().toLowerCase().split('@');
    return partes.length === 2 && /^[a-z0-9._-]+$/.test(partes[0]) && dominiosValidos.includes(partes[1]);
}

// MIDDLEWARE DE VERIFICACIÓN DE TOKEN JWT
function verificarToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ ok: false, error: 'Acceso denegado. Token no proporcionado.' });
    }

    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) {
            return res.status(403).json({ ok: false, error: 'Sesión expirada o token inválido. Vuelve a iniciar sesión.' });
        }
        req.usuarioToken = decoded;
        next();
    });
}

// 1. REGISTRO CON VALIDACIÓN ESTRICTA DE CAMPOS Y LÍMITES
app.post('/api/registro', async (req, res) => {
    const { nombre, dni, correo, password, telefono, sucursalID, rol } = req.body;
    try {
        const nombreLimpio = String(nombre || '').trim().replace(/\s+/g, ' ');
        const dniLimpio = String(dni || '').trim();
        const correoLimpio = String(correo || '').trim().toLowerCase();
        const passwordStr = String(password || '');
        const telefonoLimpio = String(telefono || '').trim();

        if (!esNombreReal(nombreLimpio)) {
            return res.status(400).json({ ok: false, error: 'Ingresa un nombre y apellido reales válidos (mínimo 2 palabras, solo letras).' });
        }
        if (!/^\d{8}$/.test(dniLimpio)) {
            return res.status(400).json({ ok: false, error: 'DNI inválido: debe tener exactamente 8 dígitos numéricos.' });
        }
        if (correoLimpio.length > 150 || !esCorreoPermitido(correoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Dominio de correo no permitido. Usa @gmail.com, @continental.edu.pe, @hotmail.com, @outlook.com o @libreriauni.com.' });
        }
        if (passwordStr.length < 6 || passwordStr.length > 50 || /\s/.test(passwordStr)) {
            return res.status(400).json({ ok: false, error: 'Contraseña inválida: debe tener entre 6 y 50 caracteres sin espacios.' });
        }
        if (!/^9\d{8}$/.test(telefonoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Celular inválido: debe tener 9 dígitos numéricos y empezar con 9.' });
        }

        const pool = await sql.connect(config);

        const check = await pool.request()
            .input('correo', sql.NVarChar, correoLimpio)
            .input('dni', sql.VarChar, dniLimpio)
            .query('SELECT CorreoGoogle, DNI FROM Usuarios WHERE CorreoGoogle = @correo OR DNI = @dni');

        if (check.recordset.length > 0) {
            if (check.recordset[0].CorreoGoogle === correoLimpio) {
                return res.status(400).json({ ok: false, error: 'Este correo electrónico ya está registrado.' });
            }
            return res.status(400).json({ ok: false, error: 'Este número de DNI ya está registrado en el sistema.' });
        }

        const correosAdmin = ['libreriauni888@gmail.com', '70998210@continental.edu.pe'];
        const esAdmin = correosAdmin.includes(correoLimpio);
        const rolFinal = esAdmin ? 'Administradora' : (rol || 'Empleado');
        const sucursalFinal = esAdmin ? null : (sucursalID ? parseInt(sucursalID) : null);

        if (!esAdmin && !sucursalFinal) {
            return res.status(400).json({ ok: false, error: 'Debes seleccionar una tienda asignada.' });
        }

        const salt = await bcrypt.genSalt(10);
        const passwordEncriptada = await bcrypt.hash(passwordStr, salt);

        await pool.request()
            .input('nombre', sql.NVarChar(150), nombreLimpio)
            .input('dni', sql.VarChar(8), dniLimpio)
            .input('correo', sql.NVarChar(150), correoLimpio)
            .input('password', sql.NVarChar(255), passwordEncriptada)
            .input('telefono', sql.VarChar(15), telefonoLimpio)
            .input('rol', sql.NVarChar(20), rolFinal)
            .input('sucursalID', sql.Int, sucursalFinal)
            .query(`
                INSERT INTO Usuarios (NombreCompleto, DNI, CorreoGoogle, Password, Telefono, Rol, SucursalID) 
                VALUES (@nombre, @dni, @correo, @password, @telefono, @rol, @sucursalID)
            `);

        res.json({ ok: true, mensaje: `Cuenta creada exitosamente como ${rolFinal}.` });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});