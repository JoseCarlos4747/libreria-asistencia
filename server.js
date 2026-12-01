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
        /^[a-zA-ZÃ¡Ã©Ã­Ã³ÃºÃÃ‰ÃÃ“ÃšÃ±Ã‘Ã¼Ãœ]{2,25}$/.test(p) &&
        /[aeiouÃ¡Ã©Ã­Ã³ÃºAEIOUÃÃ‰ÃÃ“Ãš]/.test(p) &&
        !/([a-zA-ZÃ¡Ã©Ã­Ã³ÃºÃÃ‰ÃÃ“ÃšÃ±Ã‘])\1{2,}/i.test(p) &&
        !/[^aeiouÃ¡Ã©Ã­Ã³ÃºAEIOUÃÃ‰ÃÃ“Ãš]{5,}/i.test(p)
    );
}

function esCorreoPermitido(correo) {
    const dominiosValidos = ['gmail.com', 'continental.edu.pe', 'hotmail.com', 'outlook.com', 'libreriauni.com'];
    const partes = String(correo || '').trim().toLowerCase().split('@');
    return partes.length === 2 && /^[a-z0-9._-]+$/.test(partes[0]) && dominiosValidos.includes(partes[1]);
}

function calcularDistancia(lat1, lon1, lat2, lon2) {
    const R = 6371e3;
    const rad = Math.PI / 180;
    const dLat = (lat2 - lat1) * rad;
    const dLon = (lon2 - lon1) * rad;
    const a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
              Math.cos(lat1 * rad) * Math.cos(lat2 * rad) *
              Math.sin(dLon / 2) * Math.sin(dLon / 2);
    const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    return R * c;
}

function obtenerHoraPeru() {
    const ahora = new Date(Date.now() - (5 * 60 * 60 * 1000));
    const fecha = ahora.toISOString().split('T')[0];
    const hora = ahora.toISOString().split('T')[1].slice(0, 8);
    return { fecha, hora };
}

// MIDDLEWARE DE VERIFICACIÃ“N DE TOKEN JWT
function verificarToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ ok: false, error: 'Acceso denegado. Token no proporcionado.' });
    }

    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) {
            return res.status(403).json({ ok: false, error: 'SesiÃ³n expirada o token invÃ¡lido. Vuelve a iniciar sesiÃ³n.' });
        }
        req.usuarioToken = decoded;
        next();
    });
}

// 1. REGISTRO CON VALIDACIÃ“N ESTRICTA DE CAMPOS Y DOMINIOS
app.post('/api/registro', async (req, res) => {
    const { nombre, dni, correo, password, telefono, sucursalID, rol } = req.body;
    try {
        const nombreLimpio = String(nombre || '').trim().replace(/\s+/g, ' ');
        const dniLimpio = String(dni || '').trim();
        const correoLimpio = String(correo || '').trim().toLowerCase();
        const passwordStr = String(password || '');
        const telefonoLimpio = String(telefono || '').trim();

        if (!esNombreReal(nombreLimpio)) {
            return res.status(400).json({ ok: false, error: 'Ingresa un nombre y apellido reales vÃ¡lidos (mÃ­nimo 2 palabras, solo letras).' });
        }
        if (!/^\d{8}$/.test(dniLimpio)) {
            return res.status(400).json({ ok: false, error: 'DNI invÃ¡lido: debe tener exactamente 8 dÃ­gitos numÃ©ricos.' });
        }
        if (correoLimpio.length > 150 || !esCorreoPermitido(correoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Dominio de correo no permitido. Usa @gmail.com, @continental.edu.pe, @hotmail.com, @outlook.com o @libreriauni.com.' });
        }
        if (passwordStr.length < 6 || passwordStr.length > 50 || /\s/.test(passwordStr)) {
            return res.status(400).json({ ok: false, error: 'ContraseÃ±a invÃ¡lida: debe tener entre 6 y 50 caracteres sin espacios.' });
        }
        if (!/^9\d{8}$/.test(telefonoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Celular invÃ¡lido: debe tener 9 dÃ­gitos numÃ©ricos y empezar con 9.' });
        }

        const pool = await sql.connect(config);

        const check = await pool.request()
            .input('correo', sql.NVarChar, correoLimpio)
            .input('dni', sql.VarChar, dniLimpio)
            .query('SELECT CorreoGoogle, DNI FROM Usuarios WHERE CorreoGoogle = @correo OR DNI = @dni');

        if (check.recordset.length > 0) {
            if (check.recordset[0].CorreoGoogle === correoLimpio) {
                return res.status(400).json({ ok: false, error: 'Este correo electrÃ³nico ya estÃ¡ registrado.' });
            }
            return res.status(400).json({ ok: false, error: 'Este nÃºmero de DNI ya estÃ¡ registrado en el sistema.' });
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

// 2. LOGIN CON EMISIÃ“N DE TOKEN JWT Y PROTECCIÃ“N ANTI-FUERZA BRUTA
app.post('/api/login', async (req, res) => {
    const { correo, password } = req.body;
    try {
        const correoLimpio = String(correo || '').trim().toLowerCase();
        const passwordStr = String(password || '');

        if (!correoLimpio || correoLimpio.length > 150 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Ingresa un correo electrÃ³nico vÃ¡lido.' });
        }
        if (passwordStr.length < 6 || passwordStr.length > 50) {
            return res.status(400).json({ ok: false, error: 'La contraseÃ±a debe tener entre 6 y 50 caracteres.' });
        }

        const pool = await sql.connect(config);
        const result = await pool.request()
            .input('correo', sql.NVarChar(150), correoLimpio)
            .query(`
                SELECT UsuarioID, NombreCompleto, DNI, CorreoGoogle, Password, Telefono, 
                       Rol, SucursalID, FotoPerfil, IntentosFallidos, BloqueadoHasta 
                FROM Usuarios 
                WHERE CorreoGoogle = @correo
            `);

        if (result.recordset.length === 0) {
            return res.status(401).json({ ok: false, error: 'Correo o contraseÃ±a incorrectos.' });
        }

        const usuario = result.recordset[0];

        if (usuario.BloqueadoHasta && new Date(usuario.BloqueadoHasta) > new Date()) {
            const minutosRestantes = Math.ceil((new Date(usuario.BloqueadoHasta) - new Date()) / 60000);
            return res.status(403).json({ ok: false, error: `Cuenta bloqueada por seguridad. Intente en ${minutosRestantes} minutos.` });
        }

        const passwordValida = await bcrypt.compare(passwordStr, usuario.Password);
        if (!passwordValida) {
            const nuevosIntentos = (usuario.IntentosFallidos || 0) + 1;
            const bloquear = nuevosIntentos >= 5 ? "DATEADD(MINUTE, 15, GETDATE())" : "NULL";
            await pool.request()
                .input('id', sql.Int, usuario.UsuarioID)
                .input('intentos', sql.Int, nuevosIntentos)
                .query(`UPDATE Usuarios SET IntentosFallidos = @intentos, BloqueadoHasta = ${bloquear} WHERE UsuarioID = @id`);

            return res.status(401).json({ ok: false, error: 'Correo o contraseÃ±a incorrectos.' });
        }

        await pool.request()
            .input('id', sql.Int, usuario.UsuarioID)
            .query('UPDATE Usuarios SET IntentosFallidos = 0, BloqueadoHasta = NULL WHERE UsuarioID = @id');

        const token = jwt.sign(
            { usuarioID: usuario.UsuarioID, correo: usuario.CorreoGoogle, rol: usuario.Rol },
            JWT_SECRET,
            { expiresIn: '12h' }
        );

        delete usuario.Password;
        delete usuario.IntentosFallidos;
        delete usuario.BloqueadoHasta;

        res.json({ ok: true, token, usuario });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 2B. RECUPERAR CONTRASEÃ‘A (VERIFICACIÃ“N DE IDENTIDAD: CORREO + DNI + CELULAR)
app.post('/api/recuperar-password', async (req, res) => {
    const { correo, dni, telefono, passwordNueva } = req.body;
    try {
        const correoLimpio = String(correo || '').trim().toLowerCase();
        const dniLimpio = String(dni || '').trim();
        const telefonoLimpio = String(telefono || '').trim();
        const passStr = String(passwordNueva || '');

        if (!esCorreoPermitido(correoLimpio) || !/^\d{8}$/.test(dniLimpio) || !/^9\d{8}$/.test(telefonoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Datos de verificaciÃ³n invÃ¡lidos.' });
        }
        if (passStr.length < 6 || passStr.length > 50 || /\s/.test(passStr)) {
            return res.status(400).json({ ok: false, error: 'La nueva contraseÃ±a debe tener entre 6 y 50 caracteres sin espacios.' });
        }

        const pool = await sql.connect(config);
        const check = await pool.request()
            .input('correo', sql.NVarChar(150), correoLimpio)
            .input('dni', sql.VarChar(8), dniLimpio)
            .input('telefono', sql.VarChar(15), telefonoLimpio)
            .query('SELECT UsuarioID FROM Usuarios WHERE CorreoGoogle = @correo AND DNI = @dni AND Telefono = @telefono');

        if (check.recordset.length === 0) {
            return res.status(404).json({ ok: false, error: 'Los datos no coinciden con ninguna cuenta registrada.' });
        }

        const salt = await bcrypt.genSalt(10);
        const hashNueva = await bcrypt.hash(passStr, salt);

        await pool.request()
            .input('id', sql.Int, check.recordset[0].UsuarioID)
            .input('pass', sql.NVarChar(255), hashNueva)
            .query('UPDATE Usuarios SET Password = @pass, IntentosFallidos = 0, BloqueadoHasta = NULL WHERE UsuarioID = @id');

        res.json({ ok: true, mensaje: 'ContraseÃ±a restablecida correctamente. Ya puedes iniciar sesiÃ³n.' });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 3. CAMBIAR CONTRASEÃ‘A (DESDE MI PERFIL CON TOKEN)
app.post('/api/cambiar-password', verificarToken, async (req, res) => {
    const { passwordActual, passwordNueva } = req.body;
    const usuarioID = req.usuarioToken.usuarioID;

    try {
        const nuevaStr = String(passwordNueva || '');
        if (nuevaStr.length < 6 || nuevaStr.length > 50 || /\s/.test(nuevaStr)) {
            return res.status(400).json({ ok: false, error: 'La nueva contraseÃ±a debe tener entre 6 y 50 caracteres sin espacios.' });
        }

        const pool = await sql.connect(config);
        const result = await pool.request()
            .input('id', sql.Int, parseInt(usuarioID))
            .query('SELECT Password FROM Usuarios WHERE UsuarioID = @id');

        if (result.recordset.length === 0) {
            return res.status(404).json({ ok: false, error: 'Usuario no encontrado.' });
        }

        const coincide = await bcrypt.compare(String(passwordActual || ''), result.recordset[0].Password);
        if (!coincide) {
            return res.status(400).json({ ok: false, error: 'La contraseÃ±a actual es incorrecta.' });
        }

        const salt = await bcrypt.genSalt(10);
        const hashNueva = await bcrypt.hash(nuevaStr, salt);

        await pool.request()
            .input('id', sql.Int, parseInt(usuarioID))
            .input('pass', sql.NVarChar(255), hashNueva)
            .query('UPDATE Usuarios SET Password = @pass WHERE UsuarioID = @id');

        res.json({ ok: true, mensaje: 'ContraseÃ±a actualizada correctamente.' });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 4. MARCAR ENTRADA (PROTEGIDA CON TOKEN JWT + QR + GPS)
app.post('/api/entrada', verificarToken, async (req, res) => {
    const { sucursalID, codigoQR, lat, lon, modoDemo } = req.body;
    const usuarioID = req.usuarioToken.usuarioID;

    try {
        const pool = await sql.connect(config);
        const sucRes = await pool.request()
            .input('sid', sql.Int, parseInt(sucursalID || 1))
            .query('SELECT SucursalID, Nombre, Latitud, Longitud, CodigoQR FROM Sucursales WHERE SucursalID = @sid');

        if (sucRes.recordset.length === 0) {
            return res.status(404).json({ ok: false, error: 'Tienda no encontrada.' });
        }

        const sucursal = sucRes.recordset[0];
        if (sucursal.CodigoQR && String(codigoQR || '').trim() !== sucursal.CodigoQR) {
            return res.status(400).json({ ok: false, error: `CÃ³digo QR invÃ¡lido para ${sucursal.Nombre}.` });
        }

        if (!modoDemo && sucursal.Latitud && sucursal.Longitud && lat && lon) {
            const distancia = calcularDistancia(lat, lon, parseFloat(sucursal.Latitud), parseFloat(sucursal.Longitud));
            if (distancia > 1500) {
                return res.status(400).json({ ok: false, error: `EstÃ¡s fuera del rango de la tienda (${Math.round(distancia)} m).` });
            }
        }

        const { fecha, hora } = obtenerHoraPeru();
        const dup = await pool.request()
            .input('uid', sql.Int, usuarioID)
            .input('fecha', sql.Date, fecha)
            .query('SELECT AsistenciaID FROM Asistencias WHERE UsuarioID = @uid AND Fecha = @fecha');

        if (dup.recordset.length > 0) {
            return res.status(400).json({ ok: false, error: 'Ya registraste tu entrada el dÃ­a de hoy.' });
        }

        const estado = hora <= '08:05:00' ? 'Puntual' : 'Tardanza';

        await pool.request()
            .input('uid', sql.Int, usuarioID)
            .input('sid', sql.Int, sucursal.SucursalID)
            .input('fecha', sql.Date, fecha)
            .input('hora', sql.VarChar(8), hora)
            .input('estado', sql.NVarChar(20), estado)
            .query(`
                INSERT INTO Asistencias (UsuarioID, SucursalID, Fecha, HoraEntrada, EstadoEntrada)
                VALUES (@uid, @sid, @fecha, @hora, @estado)
            `);

        res.json({ ok: true, mensaje: 'Entrada registrada correctamente', hora, estado });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 5. MARCAR SALIDA (PROTEGIDA CON TOKEN JWT)
app.post('/api/salida', verificarToken, async (req, res) => {
    const { sucursalID, codigoQR } = req.body;
    const usuarioID = req.usuarioToken.usuarioID;

    try {
        const pool = await sql.connect(config);
        const sucRes = await pool.request()
            .input('sid', sql.Int, parseInt(sucursalID || 1))
            .query('SELECT SucursalID, Nombre, CodigoQR FROM Sucursales WHERE SucursalID = @sid');

        if (sucRes.recordset.length === 0) {
            return res.status(404).json({ ok: false, error: 'Tienda no encontrada.' });
        }

        const sucursal = sucRes.recordset[0];
        if (sucursal.CodigoQR && String(codigoQR || '').trim() !== sucursal.CodigoQR) {
            return res.status(400).json({ ok: false, error: `CÃ³digo QR invÃ¡lido para ${sucursal.Nombre}.` });
        }

        const { fecha, hora } = obtenerHoraPeru();
        const regRes = await pool.request()
            .input('uid', sql.Int, usuarioID)
            .input('fecha', sql.Date, fecha)
            .query('SELECT AsistenciaID, HoraSalida FROM Asistencias WHERE UsuarioID = @uid AND Fecha = @fecha');

        if (regRes.recordset.length === 0) {
            return res.status(400).json({ ok: false, error: 'Primero debes marcar tu entrada hoy.' });
        }
        if (regRes.recordset[0].HoraSalida) {
            return res.status(400).json({ ok: false, error: 'Ya registraste tu salida hoy.' });
        }

        const estado = hora >= '18:00:00' ? 'Normal' : 'Anticipada';

        await pool.request()
            .input('aid', sql.Int, regRes.recordset[0].AsistenciaID)
            .input('hora', sql.VarChar(8), hora)
            .input('estado', sql.NVarChar(20), estado)
            .query('UPDATE Asistencias SET HoraSalida = @hora, EstadoSalida = @estado WHERE AsistenciaID = @aid');

        res.json({ ok: true, mensaje: 'Salida registrada correctamente', hora, estado });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 6. PANEL ADMINISTRADORA (EXCLUSIVO PARA ROL ADMINISTRADORA CON TOKEN)
app.get('/api/panel', verificarToken, async (req, res) => {
    if (req.usuarioToken.rol !== 'Administradora') {
        return res.status(403).json({ ok: false, error: 'Acceso denegado. Solo la Administradora puede ver este panel.' });
    }

    const { fecha } = req.query;
    try {
        const pool = await sql.connect(config);
        const request = pool.request();

        let filtroFecha = "WHERE A.Fecha = CAST(DATEADD(HOUR, -5, GETUTCDATE()) AS DATE)";
        if (fecha) {
            request.input('fecha', sql.Date, fecha);
            filtroFecha = "WHERE A.Fecha = @fecha";
        }

        const result = await request.query(`
            SELECT A.AsistenciaID, U.UsuarioID, U.NombreCompleto, S.Nombre AS Sucursal, 
                   CONVERT(varchar, A.HoraEntrada, 108) AS HoraEntrada, 
                   CONVERT(varchar, A.HoraSalida, 108) AS HoraSalida,
                   A.EstadoEntrada, A.EstadoSalida
            FROM Asistencias A
            JOIN Usuarios U ON A.UsuarioID = U.UsuarioID
            JOIN Sucursales S ON A.SucursalID = S.SucursalID
            ${filtroFecha}
            ORDER BY A.HoraEntrada DESC
        `);

        res.json({ ok: true, data: result.recordset });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 6B. LISTADO DE LAS 6 TIENDAS CON PERSONAL Y MÃ‰TRICAS DEL DÃA
app.get('/api/tiendas', verificarToken, async (req, res) => {
    if (req.usuarioToken.rol !== 'Administradora') {
        return res.status(403).json({ ok: false, error: 'Acceso denegado.' });
    }

    const { fecha } = req.query;
    try {
        const pool = await sql.connect(config);
        const request = pool.request();

        let condicionFecha = "A.Fecha = CAST(DATEADD(HOUR, -5, GETUTCDATE()) AS DATE)";
        if (fecha) {
            request.input('fecha', sql.Date, fecha);
            condicionFecha = "A.Fecha = @fecha";
        }

        const result = await request.query(`
            SELECT S.SucursalID, S.Nombre, S.Direccion, S.CodigoQR,
                   COUNT(DISTINCT U.UsuarioID) AS PersonalAsignado,
                   STRING_AGG(U.NombreCompleto, ', ') AS Empleados,
                   COUNT(CASE WHEN A.EstadoEntrada = 'Puntual' THEN 1 END) AS Puntuales,
                   COUNT(CASE WHEN A.EstadoEntrada = 'Tardanza' THEN 1 END) AS Tardanzas
            FROM Sucursales S
            LEFT JOIN Usuarios U ON U.SucursalID = S.SucursalID AND U.Rol = 'Empleado'
            LEFT JOIN Asistencias A ON A.UsuarioID = U.UsuarioID AND ${condicionFecha}
            GROUP BY S.SucursalID, S.Nombre, S.Direccion, S.CodigoQR
            ORDER BY S.SucursalID ASC
        `);

        res.json({ ok: true, data: result.recordset });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 6C. GESTIÃ“N DE PERSONAL POR ADMINISTRADORA (LISTAR, ROTAR DE TIENDA O DAR DE BAJA)
app.get('/api/empleados', verificarToken, async (req, res) => {
    if (req.usuarioToken.rol !== 'Administradora') return res.status(403).json({ ok: false, error: 'Acceso denegado.' });
    try {
        const pool = await sql.connect(config);
        const result = await pool.request().query(`
            SELECT U.UsuarioID, U.NombreCompleto, U.DNI, U.CorreoGoogle, U.Telefono, U.SucursalID, S.Nombre AS Tienda
            FROM Usuarios U
            LEFT JOIN Sucursales S ON U.SucursalID = S.SucursalID
            WHERE U.Rol = 'Empleado'
            ORDER BY U.SucursalID ASC, U.NombreCompleto ASC
        `);
        res.json({ ok: true, data: result.recordset });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

app.put('/api/empleados/:id/tienda', verificarToken, async (req, res) => {
    if (req.usuarioToken.rol !== 'Administradora') return res.status(403).json({ ok: false, error: 'Acceso denegado.' });
    const uid = parseInt(req.params.id);
    const nuevaTienda = parseInt(req.body.sucursalID);
    if (isNaN(uid) || isNaN(nuevaTienda) || nuevaTienda < 1 || nuevaTienda > 6) {
        return res.status(400).json({ ok: false, error: 'Tienda invÃ¡lida.' });
    }
    try {
        const pool = await sql.connect(config);
        await pool.request()
            .input('uid', sql.Int, uid)
            .input('sid', sql.Int, nuevaTienda)
            .query("UPDATE Usuarios SET SucursalID = @sid WHERE UsuarioID = @uid AND Rol = 'Empleado'");
        res.json({ ok: true, mensaje: 'Empleado reasignado de tienda.' });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

app.delete('/api/empleados/:id', verificarToken, async (req, res) => {
    if (req.usuarioToken.rol !== 'Administradora') return res.status(403).json({ ok: false, error: 'Acceso denegado.' });
    const uid = parseInt(req.params.id);
    if (isNaN(uid)) return res.status(400).json({ ok: false, error: 'ID invÃ¡lido.' });
    try {
        const pool = await sql.connect(config);
        await pool.request().input('uid', sql.Int, uid).query('DELETE FROM Asistencias WHERE UsuarioID = @uid');
        await pool.request().input('uid', sql.Int, uid).query("DELETE FROM Usuarios WHERE UsuarioID = @uid AND Rol = 'Empleado'");
        res.json({ ok: true, mensaje: 'Empleado eliminado del sistema.' });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 7. ACTUALIZAR PERFIL (PROTEGIDA CON TOKEN)
app.post('/api/actualizar-perfil', verificarToken, async (req, res) => {
    const { nombre, telefono, foto } = req.body;
    const usuarioID = req.usuarioToken.usuarioID;

    try {
        const nombreLimpio = String(nombre || '').trim().replace(/\s+/g, ' ');
        const telefonoLimpio = String(telefono || '').trim();

        if (!esNombreReal(nombreLimpio)) {
            return res.status(400).json({ ok: false, error: 'Ingresa un nombre y apellido reales vÃ¡lidos (mÃ­nimo 2 palabras).' });
        }
        if (!/^9\d{8}$/.test(telefonoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Celular invÃ¡lido: 9 dÃ­gitos empezando con 9.' });
        }

        const pool = await sql.connect(config);
        const result = await pool.request()
            .input('id', sql.Int, parseInt(usuarioID))
            .input('nombre', sql.NVarChar(150), nombreLimpio)
            .input('telefono', sql.VarChar(15), telefonoLimpio)
            .input('foto', sql.NVarChar(sql.MAX), foto || null)
            .query(`
                UPDATE Usuarios 
                SET NombreCompleto = @nombre, 
                    Telefono = @telefono, 
                    FotoPerfil = @foto 
                WHERE UsuarioID = @id
            `);

        if (result.rowsAffected[0] === 0) {
            return res.status(404).json({ ok: false, error: 'Usuario no encontrado en la base de datos.' });
        }

        res.json({ ok: true, fotoGuardada: foto || null });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 8. RANKING MENSUAL DE PUNTUALIDAD (PROTEGIDA CON TOKEN)
app.get('/api/ranking', verificarToken, async (req, res) => {
    const { mes } = req.query;
    try {
        const pool = await sql.connect(config);
        const request = pool.request();

        let condicionMes = "YEAR(A.Fecha) = YEAR(DATEADD(HOUR, -5, GETUTCDATE())) AND MONTH(A.Fecha) = MONTH(DATEADD(HOUR, -5, GETUTCDATE()))";
        if (mes && /^\d{4}-\d{2}$/.test(mes)) {
            const [anio, numMes] = mes.split('-');
            request.input('anio', sql.Int, parseInt(anio));
            request.input('numMes', sql.Int, parseInt(numMes));
            condicionMes = "YEAR(A.Fecha) = @anio AND MONTH(A.Fecha) = @numMes";
        }

        const result = await request.query(`
            SELECT U.UsuarioID, U.NombreCompleto,
                   COUNT(CASE WHEN A.EstadoEntrada = 'Puntual' THEN 1 END) AS Puntuales,
                   COUNT(CASE WHEN A.EstadoEntrada = 'Tardanza' THEN 1 END) AS Tardanzas
            FROM Usuarios U
            LEFT JOIN Asistencias A ON U.UsuarioID = A.UsuarioID AND ${condicionMes}
            WHERE U.Rol = 'Empleado'
            GROUP BY U.UsuarioID, U.NombreCompleto
            ORDER BY Puntuales DESC, Tardanzas ASC, U.NombreCompleto ASC
        `);
        res.json({ ok: true, data: result.recordset });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

// 8B. HISTORIAL MENSUAL INDIVIDUAL AL HACER CLIC EN UN EMPLEADO DEL RANKING
app.get('/api/ranking/detalle/:usuarioId', verificarToken, async (req, res) => {
    const usuarioId = parseInt(req.params.usuarioId);
    const { mes } = req.query;

    if (isNaN(usuarioId)) {
        return res.status(400).json({ ok: false, error: 'ID de usuario invÃ¡lido.' });
    }

    try {
        const pool = await sql.connect(config);
        const request = pool.request().input('uid', sql.Int, usuarioId);

        let condicionMes = "YEAR(A.Fecha) = YEAR(DATEADD(HOUR, -5, GETUTCDATE())) AND MONTH(A.Fecha) = MONTH(DATEADD(HOUR, -5, GETUTCDATE()))";
        if (mes && /^\d{4}-\d{2}$/.test(mes)) {
            const [anio, numMes] = mes.split('-');
            request.input('anio', sql.Int, parseInt(anio));
            request.input('numMes', sql.Int, parseInt(numMes));
            condicionMes = "YEAR(A.Fecha) = @anio AND MONTH(A.Fecha) = @numMes";
        }

        const result = await request.query(`
            SELECT CONVERT(varchar(10), A.Fecha, 23) AS Fecha,
                   S.Nombre AS Tienda,
                   CONVERT(varchar, A.HoraEntrada, 108) AS HoraEntrada,
                   CONVERT(varchar, A.HoraSalida, 108) AS HoraSalida,
                   A.EstadoEntrada,
                   A.EstadoSalida
            FROM Asistencias A
            JOIN Sucursales S ON A.SucursalID = S.SucursalID
            WHERE A.UsuarioID = @uid AND ${condicionMes}
            ORDER BY A.Fecha DESC
        `);

        res.json({ ok: true, data: result.recordset });
    } catch (err) {
        res.status(500).json({ ok: false, error: err.message });
    }
});

const port = process.env.PORT || 3000;

if (require.main === module) {
    app.listen(port, '0.0.0.0', () => console.log(`Servidor en puerto ${port}`));
}

module.exports = app;
