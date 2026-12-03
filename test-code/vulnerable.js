// XSS vulnerabilities
function renderUserInput(userInput) {
    // VULNERABLE: innerHTML with user input
    document.getElementById('content').innerHTML = userInput;
    
    // VULNERABLE: outerHTML
    document.getElementById('content').outerHTML = userInput;
    
    // VULNERABLE: document.write
    document.write(userInput);
}

function renderReactComponent({ userInput }) {
    // VULNERABLE: dangerouslySetInnerHTML
    return <div dangerouslySetInnerHTML={{ __html: userInput }} />;
}

// Template literal XSS
function buildHTML(userInput) {
    // VULNERABLE: Template literal in HTML context
    return `<div>${userInput}</div>`;
}

// Code injection
function evalUserCode(code) {
    // VULNERABLE: eval
    return eval(code);
}

function createFunction(code) {
    // VULNERABLE: Function constructor
    return new Function(code);
}

function delayedExecution(code) {
    // VULNERABLE: setTimeout with string
    setTimeout(code, 1000);
}

// SQL Injection (Node.js)
const mysql = require('mysql');
const connection = mysql.createConnection({});

function getUserUnsafe(username) {
    // VULNERABLE: String concatenation
    const query = "SELECT * FROM users WHERE username = '" + username + "'";
    return connection.query(query);
}

function getUserTemplate(username) {
    // VULNERABLE: Template literal
    const query = `SELECT * FROM users WHERE username = '${username}'`;
    return connection.query(query);
}

// Command Injection
const { exec } = require('child_process');

function pingHost(host) {
    // VULNERABLE: exec with user input
    exec(`ping -c 4 ${host}`);
}

function runCommand(cmd) {
    // VULNERABLE: execSync with user input
    const { execSync } = require('child_process');
    execSync(cmd);
}

// Path Traversal
const fs = require('fs');

function readFileUnsafe(filename) {
    // VULNERABLE: No path validation
    return fs.readFileSync(filename, 'utf8');
}

// Hardcoded secrets
const API_KEY = "sk-1234567890abcdef";
const JWT_SECRET = "my-super-secret-jwt-key";

function generateToken(user) {
    const jwt = require('jsonwebtoken');
    // VULNERABLE: Hardcoded JWT secret
    return jwt.sign({ user }, JWT_SECRET);
}

// Insecure deserialization
function parseJSON(input) {
    // VULNERABLE: JSON.parse without validation
    return JSON.parse(input);
}

function parseYAML(input) {
    // VULNERABLE: YAML.parse without validation
    const yaml = require('js-yaml');
    return yaml.parse(input);
}