const express = require('express');
const session = require('express-session');
const path = require('path');
const mysql = require('mysql');
const dotenv = require('dotenv');
const crypto = require('crypto');

dotenv.config({ path: './.env' });

const app = express();

const db = mysql.createConnection({
    host: process.env.HOST,
    user: process.env.USER,
    password: process.env.PASSWORD,
    database: process.env.DATABASE
});

db.connect((error) => {
    if (error) {
        console.log('Erro ao conectar no banco:', error);
    } else {
        console.log('Banco de dados conectado');
    }
});

app.use(session({
    secret: 'tata1234tata',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 1000 * 60 * 60 * 2 }
}));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use('/public', express.static(path.join(__dirname, 'public')));
app.use(express.static(path.join(__dirname, 'public')));

app.use(express.static(path.join(__dirname, 'assets')));

app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'hbs');


app.get('/', (req, res) => {
    res.render('login', { error: null });
});


app.post('/register', (req, res) => {
    const { nome, email, senha } = req.body;
    if (!nome || !email || !senha) {
        return res.render('login', { error: 'Preencha todos os campos do registro.' });
    }

    const hash = crypto.createHash('sha256').update(senha).digest('hex');

    db.query('SELECT id FROM usuarios WHERE email = ?', [email], (err, results) => {
        if (err) {
            console.log(err);
            return res.render('login', { error: 'Erro no banco de dados.' });
        }
        if (results.length > 0) {
            return res.render('login', { error: 'Email já cadastrado.' });
        }


        db.query(
            'INSERT INTO usuarios (nome, email, senha_hash, tipo_usuario) VALUES (?, ?, ?, ?)',
            [nome, email, hash, 'usuario'],
            (err2) => {
                if (err2) {
                    console.log(err2);
                    return res.render('login', { error: 'Erro ao registrar usuário.' });
                }
                return res.render('user', { nome });
            }
        );
    });
});


app.post('/login', (req, res) => {
    const { email, senha } = req.body;
    if (!email || !senha) {
        return res.render('login', { error: 'Preencha todos os campos de login.' });
    }
    const hash = crypto.createHash('sha256').update(senha).digest('hex');

    db.query('SELECT id, nome, senha_hash, tipo_usuario FROM usuarios WHERE email = ?', [email], (err, results) => {
        if (err) {
            console.log(err);
            return res.render('login', { error: 'Erro no banco de dados.' });
        }
        if (results.length === 0) {
            return res.render('login', { error: 'Usuário não encontrado.' });
        }

        const user = results[0];

        if (user.senha_hash !== hash) {
            return res.render('login', { error: 'Senha incorreta.' });
        }


        const tipo = user.tipo_usuario ? user.tipo_usuario.trim().toLowerCase() : "usuario";

        if (tipo === "admin") {
            return res.render('admin', { nome: user.nome });
        } else {
            return res.render('user', { nome: user.nome });
        }
    });
});


app.get('/user', (req, res) => {
    res.render('user', { nome: 'Usuário' });
});

app.get('/admin', (req, res) => {
    res.render('admin', { nome: 'Administrador' });
});

app.get('/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            console.log(err);
            return res.redirect('/');
        }
        res.clearCookie('connect.sid');
        res.redirect('/');
    });
});

app.listen(3000, () => {
    console.log('Server funcionando na porta 3000');
});

module.exports = app;
