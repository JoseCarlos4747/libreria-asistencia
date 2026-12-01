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

        if (!/^[a-zA-ZáéíóúÁÉÍÓÚñÑüÜ\s]{3,100}$/.test(nombreLimpio)) {
            return res.status(400).json({ ok: false, error: 'Nombre inválido: debe tener entre 3 y 100 caracteres y contener solo letras.' });
        }
        if (!/^\d{8}$/.test(dniLimpio)) {
            return res.status(400).json({ ok: false, error: 'DNI inválido: debe tener exactamente 8 dígitos numéricos.' });
        }
        if (correoLimpio.length > 150 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Correo electrónico inválido o supera los 150 caracteres.' });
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

// 2. LOGIN CON EMISIÓN DE TOKEN JWT
app.post('/api/login', async (req, res) => {
    const { correo, password } = req.body;
    try {
        const correoLimpio = String(correo || '').trim().toLowerCase();
        const passwordStr = String(password || '');

        if (!correoLimpio || correoLimpio.length > 150 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Ingresa un correo electrónico válido (máx. 150 caracteres).' });
        }
        if (passwordStr.length < 6 || passwordStr.length > 50) {
            return res.status(400).json({ ok: false, error: 'La contraseña debe tener entre 6 y 50 caracteres.' });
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
            return res.status(401).json({ ok: false, error: 'Correo o contraseña incorrectos.' });
        }

        const usuario = result.recordset[0];

        if (usuario.BloqueadoHasta && new Date(usuario.BloqueadoHasta) > new Date()) {
            const minutosRestantes = Math.ceil((new Date(usuario.BloqueadoHasta) - new Date()) / 60000);
            return res.status(403).json({ ok: false, error: `Cuenta bloqueada por seguridad. Intente en ${minutosRestantes} minutos.` });
        }

        const passwordValida = await bcrypt.compare(passwordStr, usuario.Password);

        if (passwordValida) {
            await pool.request()
                .input('id', sql.Int, usuario.UsuarioID)
                .query('UPDATE Usuarios SET IntentosFallidos = 0, BloqueadoHasta = NULL WHERE UsuarioID = @id');
            
            delete usuario.Password;

            const token = jwt.sign(
                { usuarioID: usuario.UsuarioID, rol: usuario.Rol, sucursalID: usuario.SucursalID },
                JWT_SECRET,
                { expiresIn: '12h' }
            );

            res.json({ ok: true, token, usuario });
        } else {
            const intentos = (usuario.IntentosFallidos || 0) + 1;
            let bloqueo = null;
            if (intentos >= 3) {
                bloqueo = new Date(new Date().getTime() + 15 * 60000);
            }
            
            await pool.request()
                .input('id', sql.Int, usuario.UsuarioID)
                .input('intentos', sql.Int, intentos)
                .input('bloqueo', sql.DateTime, bloqueo)
                .query('UPDATE Usuarios SET IntentosFallidos = @intentos, BloqueadoHasta = @bloqueo WHERE UsuarioID = @id');

            if (bloqueo) {
                return res.status(403).json({ ok: false, error: 'Demasiados intentos fallidos. Cuenta bloqueada por 15 minutos.' });
            }
            res.status(401).json({ ok: false, error: 'Correo o contraseña incorrectos.' });
        }
    } catch (err) { 
        res.status(500).json({ ok: false, error: err.message }); 
    }
});

// 3. CAMBIAR CONTRASEÑA (PROTEGIDA CON TOKEN)
app.post('/api/cambiar-password', verificarToken, async (req, res) => {
    const { correo, passwordActual, passwordNueva } = req.body;
    try {
        if (!passwordNueva || passwordNueva.length < 6 || passwordNueva.length > 50 || /\s/.test(passwordNueva)) {
            return res.status(400).json({ ok: false, error: 'La nueva contraseña debe tener entre 6 y 50 caracteres sin espacios.' });
        }

        const pool = await sql.connect(config);
        const result = await pool.request()
            .input('correo', sql.NVarChar, correo)
            .query('SELECT Password FROM Usuarios WHERE CorreoGoogle = @correo');
        if (result.recordset.length === 0) return res.status(404).json({ ok: false, error: 'Usuario no encontrado.' });

        const passwordValida = await bcrypt.compare(passwordActual, result.recordset[0].Password);
        if (!passwordValida) return res.status(401).json({ ok: false, error: 'La contraseña actual es incorrecta.' });

        const salt = await bcrypt.genSalt(10);
        const passwordNuevaEncriptada = await bcrypt.hash(passwordNueva, salt);

        await pool.request()
            .input('correo', sql.NVarChar, correo)
            .input('nueva', sql.NVarChar, passwordNuevaEncriptada)
            .query('UPDATE Usuarios SET Password = @nueva WHERE CorreoGoogle = @correo');
        
        res.json({ ok: true, mensaje: 'Contraseña actualizada correctamente.' });
    } catch (err) { 
        res.status(500).json({ ok: false, error: err.message }); 
    }
});

// 4. ENTRADA CON VALIDACIÓN DE TOKEN, QR Y GPS EN CALLE PAUCARPATA
app.post('/api/entrada', verificarToken, async (req, res) => {
    const { sucursalID, modoDemo, codigoQR, lat, lon } = req.body;
    const usuarioID = req.usuarioToken.usuarioID;

    try {
        const pool = await sql.connect(config);
        
        const sucInfo = await pool.request()
            .input('sucID', sql.Int, sucursalID)
            .query('SELECT Nombre, CodigoQR, Latitud, Longitud FROM Sucursales WHERE SucursalID = @sucID');

        if (sucInfo.recordset.length === 0) {
            return res.status(400).json({ ok: false, error: 'No tienes una sucursal asignada.' });
        }

        const qrEsperado = sucInfo.recordset[0].CodigoQR;
        if (qrEsperado && qrEsperado.trim() !== String(codigoQR || '').trim()) {
            return res.status(400).json({ ok: false, error: `QR incorrecto. Debes escanear el código de ${sucInfo.recordset[0].Nombre} (${qrEsperado}).` });
        }

        if (lat && lon) {
            const tLat = sucInfo.recordset[0].Latitud;
            const tLon = sucInfo.recordset[0].Longitud;
            const distancia = calcularDistancia(lat, lon, tLat, tLon);
            
            if (distancia > 120) {
                return res.status(400).json({ 
                    ok: false, 
                    error: `Estás fuera de zona (${Math.round(distancia)}m). Debes estar en Calle Paucarpata frente a la puerta de Ingenierías UNSA.` 
                });
            }
        } else {
            return res.status(400).json({ ok: false, error: 'Activa el GPS de tu celular para marcar asistencia.' });
        }

        const yaMarco = await pool.request()
            .input('u', sql.Int, usuarioID)
            .query("SELECT AsistenciaID FROM Asistencias WHERE UsuarioID = @u AND Fecha = CAST(DATEADD(HOUR, -5, GETUTCDATE()) AS DATE)");
        if (yaMarco.recordset.length > 0) {
            return res.status(400).json({ ok: false, error: 'Ya registraste tu entrada el día de hoy.' });
        }

        const userResult = await pool.request()
            .input('id', sql.Int, usuarioID)
            .query("SELECT CONVERT(varchar, HoraEntrada, 108) AS HoraEntrada FROM Usuarios WHERE UsuarioID = @id");
        
        const horarioOficial = userResult.recordset[0].HoraEntrada || '08:00:00';
        let horaLimiteStr = '08:05:00'; 
        
        if (typeof horarioOficial === 'string') {
            const [h, m] = horarioOficial.split(':');
            const horaLimite = new Date(); 
            horaLimite.setHours(parseInt(h), parseInt(m) + 5, 0); 
            horaLimiteStr = horaLimite.toTimeString().split(' ')[0];
        }

        let horaServidor;
        if (modoDemo) {
            horaServidor = '07:55:00';
        } else {
            const timeResult = await pool.request().query("SELECT FORMAT(DATEADD(HOUR, -5, GETUTCDATE()), 'HH:mm:ss') AS HoraActual");
            horaServidor = timeResult.recordset[0].HoraActual;
        }
        
        horaServidor = String(horaServidor);
        const estadoEntrada = horaServidor > horaLimiteStr ? 'Tardanza' : 'Puntual';

        await pool.request()
            .input('usuarioID', sql.Int, usuarioID)
            .input('sucursalID', sql.Int, sucursalID)
            .input('hora', sql.VarChar, horaServidor) 
            .input('estado', sql.NVarChar, estadoEntrada)
            .query(`
                INSERT INTO Asistencias (UsuarioID, SucursalID, Fecha, HoraEntrada, EstadoEntrada)
                VALUES (@usuarioID, @sucursalID, CAST(DATEADD(HOUR, -5, GETUTCDATE()) AS DATE), CAST(@hora AS TIME), @estado)
            `);

        res.json({ ok: true, mensaje: 'Entrada registrada en Calle Paucarpata', hora: horaServidor, estado: estadoEntrada });
    } catch (err) { 
        res.status(500).json({ ok: false, error: err.message }); 
    }
});

// 5. SALIDA CON VALIDACIÓN DE TOKEN, QR Y GPS
app.post('/api/salida', verificarToken, async (req, res) => {
    const { sucursalID, modoDemo, codigoQR, lat, lon } = req.body;
    const usuarioID = req.usuarioToken.usuarioID;

    try {
        const pool = await sql.connect(config);
        
        const sucInfo = await pool.request()
            .input('sucID', sql.Int, sucursalID)
            .query('SELECT Nombre, CodigoQR, Latitud, Longitud FROM Sucursales WHERE SucursalID = @sucID');

        if (sucInfo.recordset.length > 0 && sucInfo.recordset[0].CodigoQR && sucInfo.recordset[0].CodigoQR.trim() !== String(codigoQR || '').trim()) {
            return res.status(400).json({ ok: false, error: `QR incorrecto. Debes escanear el código de ${sucInfo.recordset[0].Nombre}.` });
        }

        if (lat && lon) {
            const tLat = sucInfo.recordset[0].Latitud;
            const tLon = sucInfo.recordset[0].Longitud;
            const distancia = calcularDistancia(lat, lon, tLat, tLon);
            
            if (distancia > 120) {
                return res.status(400).json({ 
                    ok: false, 
                    error: `Estás fuera de zona (${Math.round(distancia)}m). Acércate a Calle Paucarpata frente a la UNSA.` 
                });
            }
        } else {
            return res.status(400).json({ ok: false, error: 'Activa el GPS de tu celular para marcar salida.' });
        }

        const userResult = await pool.request()
            .input('id', sql.Int, usuarioID)
            .query("SELECT CONVERT(varchar, HoraSalida, 108) AS HoraSalida FROM Usuarios WHERE UsuarioID = @id");
        const horarioOficial = userResult.recordset[0].HoraSalida || '18:00:00';
        
        let horaServidor;
        if (modoDemo) {
            horaServidor = '18:05:00';
        } else {
            const timeResult = await pool.request().query("SELECT FORMAT(DATEADD(HOUR, -5, GETUTCDATE()), 'HH:mm:ss') AS HoraActual"); 
            horaServidor = timeResult.recordset[0].HoraActual;
        }
        horaServidor = String(horaServidor);
        const estado = horaServidor < horarioOficial ? 'Anticipada' : 'Normal';

        const result = await pool.request()
            .input('u', sql.Int, usuarioID)
            .input('h', sql.VarChar, horaServidor)
            .input('e', sql.NVarChar, estado)
            .query(`
                UPDATE Asistencias 
                SET HoraSalida = CAST(@h AS TIME), EstadoSalida = @e 
                WHERE UsuarioID = @u 
                  AND Fecha = CAST(DATEADD(HOUR, -5, GETUTCDATE()) AS DATE) 
                  AND HoraSalida IS NULL
            `);

        if (result.rowsAffected[0] > 0) res.json({ ok: true, mensaje: 'Salida registrada', hora: horaServidor, estado });
        else res.status(400).json({ ok: false, error: 'No tienes una entrada abierta hoy o ya marcaste salida.' });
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

// 6B. LISTADO DE LAS 6 TIENDAS CON PERSONAL Y MÉTRICAS DEL DÍA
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

function esNombreReal(nombre) {
    const palabras = nombre.split(' ');
    if (palabras.length < 2 || palabras.length > 5) return false;
    return palabras.every(p =>
        /^[a-zA-ZáéíóúÁÉÍÓÚñÑüÜ]{2,25}$/.test(p) &&
        /[aeiouáéíóúAEIOUÁÉÍÓÚ]/.test(p) &&
        !/([a-zA-ZáéíóúÁÉÍÓÚñÑ])\1{2,}/i.test(p) &&
        !/[^aeiouáéíóúAEIOUÁÉÍÓÚ]{5,}/i.test(p)
    );
}

// 7. ACTUALIZAR PERFIL (PROTEGIDA CON TOKEN)
app.post('/api/actualizar-perfil', verificarToken, async (req, res) => {
    const { nombre, telefono, foto } = req.body;
    const usuarioID = req.usuarioToken.usuarioID;

    try {
        const nombreLimpio = String(nombre || '').trim().replace(/\s+/g, ' ');
        const telefonoLimpio = String(telefono || '').trim();

        if (!esNombreReal(nombreLimpio)) {
            return res.status(400).json({ ok: false, error: 'Ingresa un nombre y apellido reales válidos (mínimo 2 palabras).' });
        }
        if (!/^9\d{8}$/.test(telefonoLimpio)) {
            return res.status(400).json({ ok: false, error: 'Celular inválido: 9 dígitos empezando con 9.' });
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
    const { mes } = req.query; // Formato YYYY-MM opcional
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
        return res.status(400).json({ ok: false, error: 'ID de usuario inválido.' });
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