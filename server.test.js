const request = require('supertest');
const app = require('./server');

describe('Pruebas API - Librería Asistencia', () => {

  test('GET / debe cargar la vista inicial (200)', async () => {
    const res = await request(app).get('/');
    expect(res.statusCode).toBe(200);
  });

  test('POST /api/entrada sin token debe rechazar acceso (401/403)', async () => {
    const res = await request(app).post('/api/entrada');
    expect([401, 403]).toContain(res.statusCode);
  });

  test('GET /api/panel sin token debe rechazar acceso (401/403)', async () => {
    const res = await request(app).get('/api/panel');
    expect([401, 403]).toContain(res.statusCode);
  });

  test('POST /api/login con datos vacíos debe fallar (400/401)', async () => {
    const res = await request(app).post('/api/login').send({});
    expect([400, 401]).toContain(res.statusCode);
  });

});