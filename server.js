const express = require('express');
const sql = require('mssql');
const cors = require('cors');
const bcrypt = require('bcryptjs');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));

const config = {
    server: 'LibreriaUniDB.mssql.somee.com',
    database: 'LibreriaUniDB',
    user: 'JosS_47_SQLLogin_1',
    password: 'Libreria2026!', // <-- TU CONTRASEÑA
    options: { encrypt: false, trustServerCertificate: true }
};

app.post('/api/registro', async (req, res) => {
    const { nombre, dni, correo, password, telefono, sucursalID, rol } = req.body;
    try {
        const pool = await sql.connect(config);
        
        // Validar si el correo ya existe
        const check = await pool.request().input('correo', sql.NVarChar, correo).query('SELECT * FROM Usuarios WHERE CorreoGoogle = @correo');
        if (check.recordset.length > 0) return res.status(400).json({ ok: false, error: 'Este correo ya está registrado.' });

        // ENCRIPTAR LA CONTRASEÑA
        const salt = await bcrypt.genSalt(10);
        const passwordEncriptada = await bcrypt.hash(password, salt);

        await pool.request()
            .input('nombre', sql.NVarChar, nombre).input('dni', sql.VarChar, dni).input('correo', sql.NVarChar, correo)
            .input('password', sql.NVarChar, passwordEncriptada) // <-- Guardamos la encriptada
            .input('telefono', sql.VarChar, telefono)
            .input('rol', sql.NVarChar, rol || 'Empleado').input('sucursalID', sql.Int, sucursalID ? parseInt(sucursalID) : null)
            .query(`INSERT INTO Usuarios (NombreCompleto, DNI, CorreoGoogle, Password, Telefono, Rol, SucursalID) VALUES (@nombre, @dni, @correo, @password, @telefono, @rol, @sucursalID)`);
            
        res.json({ ok: true, mensaje: 'Cuenta creada exitosamente.' });
    } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

// 2. LOGIN (Validando contraseña encriptada y bloqueo por intentos)
app.post('/api/login', async (req, res) => {
    const { correo, password } = req.body;
    try {
        const pool = await sql.connect(config);
        
        // Buscamos al usuario por correo
        const result = await pool.request().input('correo', sql.NVarChar, correo).query('SELECT * FROM Usuarios WHERE CorreoGoogle = @correo');
        
        if (result.recordset.length === 0) {
            return res.status(401).json({ ok: false, error: 'Correo o contraseña incorrectos' });
        }

        const usuario = result.recordset[0];

        // Lógica de bloqueo (si supera 3 intentos, se bloquea por 15 min)
        if (usuario.BloqueadoHasta && new Date(usuario.BloqueadoHasta) > new Date()) {
            const minutosRestantes = Math.ceil((new Date(usuario.BloqueadoHasta) - new Date()) / 60000);
            return res.status(403).json({ ok: false, error: `Cuenta bloqueada por seguridad. Intente en ${minutosRestantes} minutos.` });
        }

        // Comparar contraseña ingresada con la encriptada en la BD
        const passwordValida = await bcrypt.compare(password, usuario.Password);

        if (passwordValida) {
            // Resetear intentos fallidos si entró bien
            await pool.request().input('id', sql.Int, usuario.UsuarioID).query('UPDATE Usuarios SET IntentosFallidos = 0, BloqueadoHasta = NULL WHERE UsuarioID = @id');
            
            delete usuario.Password; // No enviamos la contraseña al frontend por seguridad
            res.json({ ok: true, usuario });
        } else {
            // Sumar intento fallido
            const intentos = (usuario.IntentosFallidos || 0) + 1;
            let bloqueo = null;
            if (intentos >= 3) {
                bloqueo = new Date(new Date().getTime() + 15 * 60000); // Bloquear 15 minutos
            }
            
            await pool.request()
                .input('id', sql.Int, usuario.UsuarioID)
                .input('intentos', sql.Int, intentos)
                .input('bloqueo', sql.DateTime, bloqueo)
                .query('UPDATE Usuarios SET IntentosFallidos = @intentos, BloqueadoHasta = @bloqueo WHERE UsuarioID = @id');

            if (bloqueo) {
                return res.status(403).json({ ok: false, error: 'Demasiados intentos fallidos. Cuenta bloqueada por 15 minutos.' });
            }
            res.status(401).json({ ok: false, error: 'Correo o contraseña incorrectos' });
        }
    } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

// 3. CAMBIAR CONTRASEÑA (Validando la antigua encriptada)
app.post('/api/cambiar-password', async (req, res) => {
    const { correo, passwordActual, passwordNueva } = req.body;
    try {
        const pool = await sql.connect(config);
        
        const result = await pool.request().input('correo', sql.NVarChar, correo).query('SELECT Password FROM Usuarios WHERE CorreoGoogle = @correo');
        if (result.recordset.length === 0) return res.status(404).json({ ok: false, error: 'Usuario no encontrado.' });

        const passwordValida = await bcrypt.compare(passwordActual, result.recordset[0].Password);
        if (!passwordValida) return res.status(401).json({ ok: false, error: 'La contraseña actual es incorrecta.' });

        const salt = await bcrypt.genSalt(10);
        const passwordNuevaEncriptada = await bcrypt.hash(passwordNueva, salt);

        await pool.request().input('correo', sql.NVarChar, correo).input('nueva', sql.NVarChar, passwordNuevaEncriptada).query('UPDATE Usuarios SET Password = @nueva WHERE CorreoGoogle = @correo');
        
        res.json({ ok: true, mensaje: 'Contraseña actualizada correctamente.' });
    } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

// ENTRADA CON VALIDACIÓN DE QR Y GPS
app.post('/api/entrada', async (req, res) => {
    const { usuarioID, sucursalID, modoDemo, codigoQR, lat, lon } = req.body;
    try {
        const pool = await sql.connect(config);
        
        // 1. Obtener datos de la sucursal (QR y Coordenadas)
        const sucInfo = await pool.request()
            .input('sucID', sql.Int, sucursalID)
            .query('SELECT CodigoQR, Latitud, Longitud FROM Sucursales WHERE SucursalID = @sucID');

        // 2. Validar Código QR
        if (sucInfo.recordset.length > 0 && sucInfo.recordset[0].CodigoQR && sucInfo.recordset[0].CodigoQR !== codigoQR) {
            return res.status(400).json({ ok: false, error: 'El QR no pertenece a tu tienda.' });
        }

        // 3. Validar Ubicación GPS
        if (lat && lon) {
            const tLat = sucInfo.recordset[0].Latitud;
            const tLon = sucInfo.recordset[0].Longitud;
            const distancia = calcularDistancia(lat, lon, tLat, tLon);
            
            // Si está a más de 50 metros, rechazamos
            if (distancia > 50) {
                return res.status(400).json({ ok: false, error: `Estás muy lejos de la tienda (${Math.round(distancia)}m). Acércate para marcar.` });
            }
        } else {
             return res.status(400).json({ ok: false, error: 'Es necesario activar el GPS para marcar asistencia.' });
        }

        // 4. Calcular Hora y Estado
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

        // 5. Insertar en la base de datos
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

// SALIDA CON VALIDACIÓN DE QR Y GPS
app.post('/api/salida', async (req, res) => {
    const { usuarioID, sucursalID, modoDemo, codigoQR, lat, lon } = req.body;
    try {
        const pool = await sql.connect(config);
        
        // 1. Validar el Código QR
        const sucInfo = await pool.request().input('sucID', sql.Int, sucursalID).query('SELECT CodigoQR, Latitud, Longitud FROM Sucursales WHERE SucursalID = @sucID');
        if (sucInfo.recordset.length > 0 && sucInfo.recordset[0].CodigoQR && sucInfo.recordset[0].CodigoQR !== codigoQR) {
            return res.status(400).json({ ok: false, error: 'El QR no pertenece a tu tienda.' });
        }

        // 2. Validar Ubicación GPS (Si el celular envía lat y lon)
        if (lat && lon) {
            const tLat = sucInfo.recordset[0].Latitud;
            const tLon = sucInfo.recordset[0].Longitud;
            const distancia = calcularDistancia(lat, lon, tLat, tLon);
            
            // Si está a más de 50 metros, rechazamos
            if (distancia > 50) {
                return res.status(400).json({ ok: false, error: `Estás muy lejos de la tienda (${Math.round(distancia)}m). Acércate para marcar.` });
            }
        } else {
             return res.status(400).json({ ok: false, error: 'Es necesario activar el GPS para marcar asistencia.' });
        }

        // 3. Registrar la salida
        const userResult = await pool.request().input('id', sql.Int, usuarioID).query("SELECT CONVERT(varchar, HoraSalida, 108) AS HoraSalida FROM Usuarios WHERE UsuarioID = @id");
        const horarioOficial = userResult.recordset[0].HoraSalida;
        
        let horaServidor;
        if (modoDemo) {
            const [h, m] = horarioOficial.split(':');
            const horaSimulada = new Date(); horaSimulada.setHours(parseInt(h) + 1, 15, 0);
            horaServidor = horaSimulada.toTimeString().split(' ')[0];
        } else {
            const timeResult = await pool.request().query("SELECT FORMAT(GETDATE(), 'HH:mm:ss') as HoraActual"); 
            horaServidor = timeResult.recordset[0].HoraActual;
        }
        horaServidor = String(horaServidor);
        const estado = horaServidor < horarioOficial ? 'Anticipada' : 'Normal';

        const result = await pool.request()
            .input('u', sql.Int, usuarioID).input('h', sql.VarChar, horaServidor).input('e', sql.NVarChar, estado)
            .query(`UPDATE Asistencias SET HoraSalida = CAST(@h AS TIME), EstadoSalida = @e WHERE UsuarioID = @u AND Fecha = CAST(GETDATE() AS DATE) AND HoraSalida IS NULL`);

        if (result.rowsAffected[0] > 0) res.json({ ok: true, mensaje: 'Salida registrada', hora: horaServidor, estado });
        else res.status(400).json({ ok: false, error: 'No hay entrada hoy o ya marcaste salida.' });
    } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

app.get('/api/panel', async (req, res) => {
    const { fecha } = req.query; // Recibe la fecha elegida (ej. '2026-11-29')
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

// Función para calcular distancia en metros entre dos coordenadas
function calcularDistancia(lat1, lon1, lat2, lon2) {
    const R = 6371e3; // Radio de la Tierra en metros
    const rad = Math.PI / 180;
    const dLat = (lat2 - lat1) * rad;
    const dLon = (lon2 - lon1) * rad;
    const a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
              Math.cos(lat1 * rad) * Math.cos(lat2 * rad) *
              Math.sin(dLon / 2) * Math.sin(dLon / 2);
    const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    return R * c; // Devuelve la distancia en metros
}

// RUTA PARA ACTUALIZAR PERFIL (Foto, Nombre, Teléfono)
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

// RUTA PARA EL RANKING DE PUNTUALIDAD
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
    } catch (err) { res.status(500).json({ ok: false, error: err.message }); }
});

const port = process.env.PORT || 3000;
app.listen(port, '0.0.0.0', () => console.log(`Servidor en puerto ${port}`));