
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

// Better Auth session verification
async function verifyAuth(req, res, next) {
  try {
    const cookie = req.headers.cookie;

    if (!cookie) {
      return res.status(401).json({
        success: false,
        message: 'Please login first',
      });
    }

    const response = await fetch(
      `${process.env.BETTER_AUTH_URL}/api/auth/get-session`,
      {
        headers: {
          cookie,
          'content-type': 'application/json',
        },
      }
    );

    if (!response.ok) {
      return res.status(401).json({
        success: false,
        message: 'Invalid or expired session',
      });
    }

    const sessionData = await response.json();

    if (!sessionData?.user) {
      return res.status(401).json({
        success: false,
        message: 'Unauthorized',
      });
    }

    req.user = sessionData.user;
    next();
  } catch (error) {
    console.error('Authentication Error:', error);

    res.status(500).json({
      success: false,
      message: 'Authentication verification failed',
    });
  }
}

// Role verification
function requireRole(role) {
  return (req, res, next) => {
    if (req.user?.role !== role) {
      return res.status(403).json({
        success: false,
        message: 'Access denied',
      });
    }

    next();
  };
}

// Home
app.get('/', (req, res) => {
  res.send('WedPlan server is running');
});

// Add User
app.post('/users', async (req, res) => {
  try {
    const result = await users.insertOne(req.body);

    res.status(201).json({
      success: true,
      message: 'User added successfully',
      insertedId: result.insertedId,
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: 'Failed to add user',
    });
  }
});

// Get Users
app.get('/users', async (req, res) => {
  try {
    const result = await users.find({}).toArray();

    res.status(200).json({
      success: true,
      totalUsers: result.length,
      users: result,
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Failed to get users',
    });
  }
});

// Add Service - Vendor only
app.post('/services', verifyAuth, requireRole('vendor'), async (req, res) => {
  try {
    const {
      title,
      category,
      description,
      location,
      price,
      images,
    } = req.body;

    if (
      !title ||
      !category ||
      !description ||
      !location ||
      price === undefined ||
      !Array.isArray(images)
    ) {
      return res.status(400).json({
        success: false,
        message: 'Please provide all required fields',
      });
    }

    const newService = {
      title,
      category,
      description,
      location,
      price: Number(price),
      images,
      vendorId: req.user.id,
      vendorName: req.user.name,
      vendorEmail: req.user.email,
      status: 'pending',
      isActive: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await services.insertOne(newService);

    res.status(201).json({
      success: true,
      message: 'Service added successfully',
      serviceId: result.insertedId,
    });
  } catch (error) {
    console.error('Add Service Error:', error);

    res.status(500).json({
      success: false,
      message: 'Failed to add service',
    });
  }
});

// Get Approved Services
app.get('/services', async (req, res) => {
  try {
    const result = await services.aggregate([
      {
        $match: {
          status: 'approved',
          isActive: true,
        },
      },
      {
        $addFields: {
          vendorObjectId: {
            $convert: {
              input: '$vendorId',
              to: 'objectId',
              onError: null,
              onNull: null,
            },
          },
        },
      },
      {
        $lookup: {
          from: 'user',
          localField: 'vendorObjectId',
          foreignField: '_id',
          as: 'vendor',
        },
      },
      {
        $project: {
          vendorObjectId: 0,
        },
      },
    ]).toArray();

    res.status(200).json({
      success: true,
      totalServices: result.length,
      services: result,
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: 'Failed to get services',
    });
  }
});

// Get Single Service
app.get('/services/:id', async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: 'Invalid service ID',
      });
    }

    const service = await services.findOne({
      _id: new ObjectId(id),
      status: 'approved',
      isActive: true,
    });

    if (!service) {
      return res.status(404).json({
        success: false,
        message: 'Service not found or unavailable',
      });
    }

    const vendorId = ObjectId.isValid(service.vendorId)
      ? new ObjectId(service.vendorId)
      : service.vendorId;

    const vendor = await users.findOne(
      { _id: vendorId },
      {
        projection: {
          name: 1,
          email: 1,
          image: 1,
          businessName: 1,
        },
      }
    );

    res.status(200).json({
      success: true,
      service: {
        ...service,
        vendor,
      },
    });
  } catch (error) {
    console.error('Get Service Error:', error);

    res.status(500).json({
      success: false,
      message: 'Failed to get service details',
    });
  }
});

// Create Booking - Customer only
app.post('/bookings', verifyAuth, requireRole('customer'), async (req, res) => {
  try {
    const { serviceId, eventDate, eventLocation, message } = req.body;

    if (
      !serviceId ||
      !ObjectId.isValid(serviceId) ||
      !eventDate ||
      !eventLocation
    ) {
      return res.status(400).json({
        success: false,
        message: 'Invalid booking information',
      });
    }

    const service = await services.findOne({
      _id: new ObjectId(serviceId),
      status: 'approved',
      isActive: true,
    });

    if (!service) {
      return res.status(404).json({
        success: false,
        message: 'Service is unavailable',
      });
    }

    if (String(service.vendorId) === String(req.user.id)) {
      return res.status(403).json({
        success: false,
        message: 'You cannot book your own service',
      });
    }

    const existingBooking = await bookings.findOne({
      customerId: req.user.id,
      serviceId: serviceId,
      eventDate,
      status: 'pending',
    });

    if (existingBooking) {
      return res.status(409).json({
        success: false,
        message: 'You already requested this service for this date',
      });
    }

    const newBooking = {
      serviceId,
      vendorId: String(service.vendorId),
      customerId: req.user.id,
      eventDate,
      eventLocation,
      message: message || '',
      status: 'pending',
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await bookings.insertOne(newBooking);

    res.status(201).json({
      success: true,
      message: 'Booking request submitted successfully',
      bookingId: result.insertedId,
    });
  } catch (error) {
    console.error('Booking Error:', error);

    res.status(500).json({
      success: false,
      message: 'Failed to submit booking',
    });
  }
});

// Customer's Bookings
app.get('/bookings/my', verifyAuth, requireRole('customer'), async (req, res) => {
  try {
    const result = await bookings.find({
      customerId: req.user.id,
    }).toArray();

    res.status(200).json({
      success: true,
      totalBookings: result.length,
      bookings: result,
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Failed to get bookings',
    });
  }
});

// Vendor's Booking Requests
app.get('/bookings/vendor', verifyAuth, requireRole('vendor'), async (req, res) => {
  try {
    const result = await bookings.find({
      vendorId: req.user.id,
    }).toArray();

    res.status(200).json({
      success: true,
      totalBookings: result.length,
      bookings: result,
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Failed to get booking requests',
    });
  }
});

// Start Server
app.listen(port, () => {
  console.log(`WedPlan server is running on port ${port}`);
});
