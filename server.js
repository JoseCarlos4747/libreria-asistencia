const express = require('express');
const sql = require('mssql');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));

// SERVIR ARCHIVOS DE LA CARPETA PUBLIC (login.html, empleado.html, admin.html, etc.)
app.use(express.static(path.join(__dirname, 'public')));

// Ruta raíz redirige directo a login.html
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

const config = {
    server: 'LibreriaUniDB.mssql.somee.com',
    database: 'LibreriaUniDB',
    user: 'JosS_47_SQLLogin_1',
    password: 'Libreria2026!',
    options: { encrypt: false, trustServerCertificate: true }
};

// 1. REGISTRO CON VALIDACIÓN ESTRICTA DE CAMPOS Y LÍMITES
app.post('/api/registro', async (req, res) => {
    const { nombre, dni, correo, password, telefono, sucursalID, rol } = req.body;
    try {
        const nombreLimpio = String(nombre || '').trim().replace(/\s+/g, ' ');
        const dniLimpio = String(dni || '').trim();
        const correoLimpio = String(correo || '').trim().toLowerCase();
        const passwordStr = String(password || '');
        const telefonoLimpio = String(telefono || '').trim();

        // Validaciones de formato y longitud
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
        
        // Validar duplicado de correo o DNI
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

// 2. LOGIN CON VALIDACIÓN DE FORMATO Y LÍMITES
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
            .query('SELECT * FROM Usuarios WHERE CorreoGoogle = @correo');
        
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
            res.json({ ok: true, usuario });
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

// 3. CAMBIAR CONTRASEÑA
app.post('/api/cambiar-password', async (req, res) => {
    const { correo, passwordActual, passwordNueva } = req.body;
    try {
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

// 4. ENTRADA CON VALIDACIÓN DE QR Y GPS
app.post('/api/entrada', async (req, res) => {
    const { usuarioID, sucursalID, modoDemo, codigoQR, lat, lon } = req.body;
    try {
        const pool = await sql.connect(config);
        
        const sucInfo = await pool.request()
            .input('sucID', sql.Int, sucursalID)
            .query('SELECT CodigoQR, Latitud, Longitud FROM Sucursales WHERE SucursalID = @sucID');

        if (sucInfo.recordset.length > 0 && sucInfo.recordset[0].CodigoQR && sucInfo.recordset[0].CodigoQR !== codigoQR) {
            return res.status(400).json({ ok: false, error: 'El QR no pertenece a tu tienda.' });
        }

        if (lat && lon) {
            const tLat = sucInfo.recordset[0].Latitud;
            const tLon = sucInfo.recordset[0].Longitud;
            const distancia = calcularDistancia(lat, lon, tLat, tLon);
            
            if (distancia > 50) {
                return res.status(400).json({ ok: false, error: `Estás muy lejos de la tienda (${Math.round(distancia)}m). Acércate para marcar.` });
            }
        } else {
            return res.status(400).json({ ok: false, error: 'Es necesario activar el GPS para marcar asistencia.' });
        }

        const userResult = await pool.request()
            .input('id', sql.Int, usuarioID)
            .query("SELECT CONVERT(varchar, HoraEntrada, 108) AS HoraEntrada FROM Usuarios WHERE UsuarioID = @id");
        
        const horarioOficial = userResult.recordset[0].HoraEntrada;
        let horaLimiteStr = '08:05:00'; 
        
        if (typeof horarioOficial === 'string') {
            const [h, m] = horarioOficial.split(':');
            const horaLimite = new Date(); 
            horaLimite.setHours(parseInt(h), parseInt(m) + 5, 0); 
            horaLimiteStr = horaLimite.toTimeString().split(' ')[0];
        }

        let horaServidor;
        if (modoDemo) {
            if (typeof horarioOficial === 'string') {
                const [h, m] = horarioOficial.split(':');
                const horaSimulada = new Date(); 
                horaSimulada.setHours(parseInt(h) - 1, 45, 0); 
                horaServidor = horaSimulada.toTimeString().split(' ')[0];
            } else {
                horaServidor = '07:45:00';
            }
        } else {
            const timeResult = await pool.request().query("SELECT FORMAT(GETDATE(), 'HH:mm:ss') as HoraActual");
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
                VALUES (@usuarioID, @sucursalID, CAST(GETDATE() AS DATE), CAST(@hora AS TIME), @estado)
            `);

        res.json({ ok: true, mensaje: 'Entrada registrada', hora: horaServidor, estado: estadoEntrada });
    } catch (err) { 
        res.status(500).json({ ok: false, error: err.message }); 
    }
});

// 5. SALIDA CON VALIDACIÓN DE QR Y GPS
app.post('/api/salida', async (req, res) => {
    const { usuarioID, sucursalID, modoDemo, codigoQR, lat, lon } = req.body;
    try {
        const pool = await sql.connect(config);
        
        const sucInfo = await pool.request()
            .input('sucID', sql.Int, sucursalID)
            .query('SELECT CodigoQR, Latitud, Longitud FROM Sucursales WHERE SucursalID = @sucID');
        if (sucInfo.recordset.length > 0 && sucInfo.recordset[0].CodigoQR && sucInfo.recordset[0].CodigoQR !== codigoQR) {
            return res.status(400).json({ ok: false, error: 'El QR no pertenece a tu tienda.' });
        }

        if (lat && lon) {
            const tLat = sucInfo.recordset[0].Latitud;
            const tLon = sucInfo.recordset[0].Longitud;
            const distancia = calcularDistancia(lat, lon, tLat, tLon);
            
            if (distancia > 50) {
                return res.status(400).json({ ok: false, error: `Estás muy lejos de la tienda (${Math.round(distancia)}m). Acércate para marcar.` });
            }
        } else {
            return res.status(400).json({ ok: false, error: 'Es necesario activar el GPS para marcar asistencia.' });
        }

        const userResult = await pool.request()
            .input('id', sql.Int, usuarioID)
            .query("SELECT CONVERT(varchar, HoraSalida, 108) AS HoraSalida FROM Usuarios WHERE UsuarioID = @id");
        const horarioOficial = userResult.recordset[0].HoraSalida;
        
        let horaServidor;
        if (modoDemo) {
            const [h, m] = horarioOficial.split(':');
            const horaSimulada = new Date(); 
            horaSimulada.setHours(parseInt(h) + 1, 15, 0);
            horaServidor = horaSimulada.toTimeString().split(' ')[0];
        } else {
            const timeResult = await pool.request().query("SELECT FORMAT(GETDATE(), 'HH:mm:ss') as HoraActual"); 
            horaServidor = timeResult.recordset[0].HoraActual;
        }
        horaServidor = String(horaServidor);
        const estado = horaServidor < horarioOficial ? 'Anticipada' : 'Normal';

        const result = await pool.request()
            .input('u', sql.Int, usuarioID)
            .input('h', sql.VarChar, horaServidor)
            .input('e', sql.NVarChar, estado)
            .query(`UPDATE Asistencias SET HoraSalida = CAST(@h AS TIME), EstadoSalida = @e WHERE UsuarioID = @u AND Fecha = CAST(GETDATE() AS DATE) AND HoraSalida IS NULL`);

        if (result.rowsAffected[0] > 0) res.json({ ok: true, mensaje: 'Salida registrada', hora: horaServidor, estado });
        else res.status(400).json({ ok: false, error: 'No hay entrada hoy o ya marcaste salida.' });
    } catch (err) { 
        res.status(500).json({ ok: false, error: err.message }); 
    }
});

// 6. PANEL ADMINISTRADORA CON FILTRO DE FECHA
app.get('/api/panel', async (req, res) => {
    const { fecha } = req.query;
    try {
        const pool = await sql.connect(config);
        const request = pool.request();
        
        let filtroFecha = "WHERE A.Fecha = CAST(GETDATE() AS DATE)";
        if (fecha) {
            request.input('fecha', sql.Date, fecha);
            filtroFecha = "WHERE A.Fecha = @fecha";
        }

        const result = await request.query(`
            SELECT A.AsistenciaID, U.NombreCompleto, S.Nombre AS Sucursal, 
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

// 7. ACTUALIZAR PERFIL (Foto, Nombre, Teléfono)
app.post('/api/actualizar-perfil', async (req, res) => {
    const { usuarioID, nombre, telefono, foto } = req.body;
    try {
        const pool = await sql.connect(config);
        const result = await pool.request()
            .input('id', sql.Int, parseInt(usuarioID))
            .input('nombre', sql.NVarChar(150), nombre)
            .input('telefono', sql.VarChar(15), telefono)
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
        console.error('Error al actualizar perfil:', err);
        res.status(500).json({ ok: false, error: err.message }); 
    }
});

// 8. RANKING DE PUNTUALIDAD
app.get('/api/ranking', async (req, res) => {
    try {
        const pool = await sql.connect(config);
        const result = await pool.request().query(`
            SELECT U.NombreCompleto, 
                   COUNT(CASE WHEN A.EstadoEntrada = 'Puntual' THEN 1 END) AS Puntuales
            FROM Usuarios U
            LEFT JOIN Asistencias A ON U.UsuarioID = A.UsuarioID
            WHERE U.Rol = 'Empleado'
            GROUP BY U.NombreCompleto
            ORDER BY Puntuales DESC
        `);
        res.json({ ok: true, data: result.recordset });
    } catch (err) { 
        res.status(500).json({ ok: false, error: err.message }); 
    }
});

const port = process.env.PORT || 3000;
app.listen(port, '0.0.0.0', () => console.log(`Servidor en puerto ${port}`));