
import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import { MongoClient, ObjectId } from 'mongodb';

const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(express.json());
app.use(cors({
  origin: process.env.CLIENT_URL,
  credentials: true,
}));

// MongoDB
const client = new MongoClient(process.env.MONGODB_URI);

await client.connect();

console.log('Successfully connected to MongoDB!');

const database = client.db('wedplandb');
const users = database.collection('user');
const services = database.collection('services');
const bookings = database.collection('bookings');
