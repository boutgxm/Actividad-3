const express = require("express");
const bodyParser = require("body-parser");
const fs = require("fs").promises;
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const SECRET = "clave_super_secreta";
const verificarToken = (req, res, next) => {
  const header = req.headers["authorization"];

  if (!header) {
    return res.status(401).json({ error: "Token requerido" });
  }

  const token = header.split(" ")[1];

  try {
    const decoded = jwt.verify(token, SECRET);
    req.usuario = decoded.usuario;
    next();
  } catch (error) {
    return res.status(401).json({ error: "Token inválido" });
  }
};

const app = express();
const PORT = 3000;

const leerTareas = async () => {
  const data = await fs.readFile("tareas.json", "utf-8");
  return JSON.parse(data);
};

const guardarTareas = async (tareas) => {
  await fs.writeFile("tareas.json", JSON.stringify(tareas, null, 2));
};

const leerUsuarios = async () => {
  const data = await fs.readFile("usuarios.json", "utf-8");
  return JSON.parse(data);
};

const guardarUsuarios = async (usuarios) => {
  await fs.writeFile("usuarios.json", JSON.stringify(usuarios, null, 2));
};

// Middleware de autenticación (TOKEN)
const auth = (req, res, next) => {
  const header = req.headers.authorization;

  if (!header) {
    return res.status(401).json({ error: "Token requerido" });
  }

  const token = header.split(" ")[1];

  try {
    jwt.verify(token, SECRET);
    next();
  } catch (error) {
    res.status(401).json({ error: "Token inválido" });
  }
};


// Middleware para leer JSON
app.use(bodyParser.json());

// Ruta prueba
app.get("/", (req, res) => {
  res.send("API de Tareas funcionando");
});

app.get("/tareas", verificarToken, async (req, res) => {
  const tareas = await leerTareas();
  res.json(tareas);
});

app.post("/tareas", verificarToken, async (req, res) => {
  const { titulo, descripcion } = req.body;

  if (!titulo || !descripcion) {
    return res.status(400).json({ error: "Faltan datos" });
  }

  const tareas = await leerTareas();

  const nuevaTarea = {
    id: Date.now(),
    titulo,
    descripcion
  };

  tareas.push(nuevaTarea);
  await guardarTareas(tareas);

  res.status(201).json(nuevaTarea);
});

app.put("/tareas/:id", verificarToken, async (req, res) => {
  const { id } = req.params;
  const { titulo, descripcion } = req.body;

  const tareas = await leerTareas();
  const tarea = tareas.find(t => t.id == id);

  if (!tarea) {
    return res.status(404).json({ error: "Tarea no encontrada" });
  }

  tarea.titulo = titulo || tarea.titulo;
  tarea.descripcion = descripcion || tarea.descripcion;

  await guardarTareas(tareas);
  res.json(tarea);
});

app.delete("/tareas/:id", verificarToken, async (req, res) => {
  const { id } = req.params;

  let tareas = await leerTareas();
  tareas = tareas.filter(t => t.id != id);

  await guardarTareas(tareas);
  res.json({ mensaje: "Tarea eliminada" });
});

app.post("/register", async (req, res) => {
  const { usuario, password } = req.body;

  if (!usuario || !password) {
    return res.status(400).json({ error: "Faltan datos" });
  }

  const usuarios = await leerUsuarios();

  const existe = usuarios.find(u => u.usuario === usuario);
  if (existe) {
    return res.status(400).json({ error: "Usuario ya existe" });
  }

  const hash = await bcrypt.hash(password, 10);

  usuarios.push({
    usuario,
    password: hash
  });

  await guardarUsuarios(usuarios);

  res.json({ mensaje: "Usuario registrado correctamente" });
});

app.post("/login", async (req, res) => {
  const { usuario, password } = req.body;

  const usuarios = await leerUsuarios();
  const user = usuarios.find(u => u.usuario === usuario);

  if (!user) {
    return res.status(400).json({ error: "Credenciales incorrectas" });
  }

  const valido = await bcrypt.compare(password, user.password);
  if (!valido) {
    return res.status(400).json({ error: "Credenciales incorrectas" });
  }

  const token = jwt.sign({ usuario }, SECRET, {
    expiresIn: "1h"
  });

  res.json({ token });
});

// Middleware de errores global
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Error interno del servidor" });
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});