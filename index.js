import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import { MongoClient, ObjectId } from 'mongodb';
import { createRemoteJWKSet, jwtVerify } from 'jose';

// Admin user data
function normalizePlan(plan) {
  if (plan === 'premium') return 'premium';
  if (plan === 'free') return 'free';
  return null;
}

/**
 * Parses an event date into midnight UTC of that calendar day. The Next.js
 * client stores eventDate the same way, so duplicate detection compares
 * equal values no matter which API created the booking.
 */
function normalizeEventDate(value) {
  if (typeof value !== 'string') return null;

  const match = value.trim().match(/^(\d{4})-(\d{2})-(\d{2})(?:$|T)/);

  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));

  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    return null;
  }

  return date;
}

const DUPLICATE_BOOKING_MESSAGE =
  'You already have a booking for this service on this date';

function toAdminUser(user) {
  let createdAt = user.createdAt ?? null;

  if (createdAt instanceof Date) {
    createdAt = createdAt.toISOString();
  }

  return {
    id: user._id.toString(),
    name: user.name ?? null,
    email: user.email ?? null,
    image: user.image ?? null,
    role: user.role ?? null,
    isBlocked: user.isBlocked === true,
    businessName: user.businessName ?? null,
    plan: normalizePlan(user.plan),
    createdAt,
  };
}

const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(express.json());

app.use(
  cors({
    origin: process.env.CLIENT_URL,
    credentials: true,
  })
);

app.disable('x-powered-by');

// Security Headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=()'
  );
  next();
});

// Rate Limit
const rateBuckets = new Map();

function rateLimit({ windowMs, max }) {
  return (req, res, next) => {
    const now = Date.now();
    const key = `${req.ip}:${req.baseUrl}`;
    const bucket = rateBuckets.get(key);

    if (!bucket || bucket.resetAt <= now) {
      rateBuckets.set(key, {
        count: 1,
        resetAt: now + windowMs,
      });
      return next();
    }

    if (bucket.count >= max) {
      const retryAfter = Math.max(
        1,
        Math.ceil((bucket.resetAt - now) / 1000)
      );

      res.setHeader('Retry-After', String(retryAfter));

      return res.status(429).json({
        success: false,
        message: 'Too many requests. Please try again shortly',
      });
    }

    bucket.count += 1;
    next();
  };
}

app.use('/services', rateLimit({ windowMs: 60_000, max: 120 }));
app.use('/admin', rateLimit({ windowMs: 60_000, max: 120 }));
app.use('/bookings', rateLimit({ windowMs: 60_000, max: 60 }));

// MongoDB Connection
const client = new MongoClient(process.env.MONGODB_URI);

await client.connect();

console.log('Successfully connected to MongoDB!');

const database = client.db('wedplandb');

const users = database.collection('user');
const services = database.collection('services');
const bookings = database.collection('bookings');
const sessions = database.collection('session');

// Better Auth JWT Setup
const authBaseUrl = (process.env.BETTER_AUTH_URL ?? '')
  .trim()
  .replace(/\/+$/, '');

if (!authBaseUrl) {
  throw new Error(
    'BETTER_AUTH_URL must be set so the API server can verify Better Auth JWTs'
  );
}

const jwtIssuer = (process.env.JWT_ISSUER ?? authBaseUrl)
  .trim()
  .replace(/\/+$/, '');

const jwtAudience = (process.env.JWT_AUDIENCE ?? authBaseUrl)
  .trim()
  .replace(/\/+$/, '');

const jwksUrl = new URL(
  process.env.BETTER_AUTH_JWKS_URL?.trim() ||
    `${authBaseUrl}/api/auth/jwks`
);

const jwks = createRemoteJWKSet(jwksUrl, {
  timeoutDuration: 5_000,
  cooldownDuration: 30_000,
  cacheMaxAge: 600_000,
});

const VALID_ROLES = new Set(['admin', 'vendor', 'customer']);

// Public Service Fields
// Only what the public service cards and details view need. Internal fields
// (vendorEmail, status, plan, isActive) must never reach anonymous visitors.
const PUBLIC_SERVICE_FIELDS = {
  _id: 1,
  title: 1,
  category: 1,
  description: 1,
  price: 1,
  location: 1,
  images: 1,
  coverImage: 1,
  vendorId: 1,
  vendorName: 1,
  createdAt: 1,
  updatedAt: 1,
};

const PUBLIC_VENDOR_FIELDS = {
  name: 1,
  image: 1,
  businessName: 1,
};

// Find User by ID
function getUserIdFilter(userId) {
  if (ObjectId.isValid(userId)) {
    return {
      $or: [
        { _id: userId },
        { _id: new ObjectId(userId) },
      ],
    };
  }

  return { _id: userId };
}

// Verify JWT Token
async function verifyAuth(req, res, next) {
  const authorization = req.headers.authorization;

  if (!authorization || !/^Bearer\s+/i.test(authorization)) {
    return res.status(401).json({
      success: false,
      message: 'Please login first',
    });
  }

  const token = authorization.replace(/^Bearer\s+/i, '').trim();

  if (!token) {
    return res.status(401).json({
      success: false,
      message: 'Please login first',
    });
  }

  let payload;

  try {
    const result = await jwtVerify(token, jwks, {
      algorithms: ['EdDSA'],
      issuer: jwtIssuer,
      audience: jwtAudience,
      clockTolerance: 5,
    });

    payload = result.payload;
  } catch (error) {
    console.warn(
      'JWT verification failed:',
      error?.code ?? error?.message
    );

    const jwksUnavailable =
      error?.code === 'ERR_JWKS_TIMEOUT' ||
      error?.code === 'ERR_JWKS_INVALID_200_RESPONSE';

    if (jwksUnavailable) {
      return res.status(503).json({
        success: false,
        message: 'Authentication service unavailable',
      });
    }

    return res.status(401).json({
      success: false,
      message: 'Invalid or expired token',
    });
  }

  if (
    typeof payload.sub !== 'string' ||
    !payload.sub ||
    typeof payload.exp !== 'number'
  ) {
    return res.status(401).json({
      success: false,
      message: 'Invalid token payload',
    });
  }

  try {
    const dbUser = await users.findOne(
      getUserIdFilter(payload.sub)
    );

    if (!dbUser) {
      return res.status(401).json({
        success: false,
        message: 'User account not found',
      });
    }

    if (dbUser.isBlocked === true) {
      return res.status(403).json({
        success: false,
        message: 'Your account has been blocked',
      });
    }

    if (!VALID_ROLES.has(dbUser.role)) {
      return res.status(403).json({
        success: false,
        message: 'Access denied',
      });
    }

    req.user = {
      id: String(dbUser._id),
      name: dbUser.name ?? null,
      email: dbUser.email ?? null,
      image: dbUser.image ?? null,
      role: dbUser.role,
      isBlocked: false,
    };

    next();
  } catch (error) {
    console.error('Authentication Error:', error);

    res.status(500).json({
      success: false,
      message: 'Authentication verification failed',
    });
  }
}

// Check User Role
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

const requireAdmin = requireRole('admin');

// Home
app.get('/', (req, res) => {
  res.send('WedPlan server is running');
});

// ADMIN: MANAGE USERS

// Get All Users
app.get(
  '/admin/users',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { search = '', role = '' } = req.query;

      const allowedRoles = ['admin', 'vendor', 'customer'];

      if (role && !allowedRoles.includes(role)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid user role',
        });
      }

      const filter = {};

      if (role) {
        filter.role = role;
      }

      if (search.trim()) {
        const safeSearch = search.trim().replace(
          /[.*+?^${}()|[\]\\]/g,
          '\\$&'
        );

        filter.$or = [
          { name: { $regex: safeSearch, $options: 'i' } },
          { email: { $regex: safeSearch, $options: 'i' } },
        ];
      }

      const page = Math.max(
        Number.parseInt(req.query.page, 10) || 1,
        1
      );

      const limit = Math.min(
        Math.max(Number.parseInt(req.query.limit, 10) || 20, 1),
        100
      );

      const skip = (page - 1) * limit;

      const projection = {
        name: 1,
        email: 1,
        image: 1,
        role: 1,
        isBlocked: 1,
        businessName: 1,
        plan: 1,
        createdAt: 1,
      };

      const [result, totalUsers] = await Promise.all([
        users
          .find(filter, { projection })
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        users.countDocuments(filter),
      ]);

      res.status(200).json({
        success: true,
        totalUsers,
        currentPage: page,
        totalPages: Math.ceil(totalUsers / limit),
        users: result.map(toAdminUser),
      });
    } catch (error) {
      console.error('Get Admin Users Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to get users',
      });
    }
  }
);

// Get Single User
app.get(
  '/admin/users/:id',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid user ID',
        });
      }

      const user = await users.findOne(
        getUserIdFilter(id),
        {
          projection: {
            name: 1,
            email: 1,
            image: 1,
            role: 1,
            isBlocked: 1,
            businessName: 1,
            plan: 1,
            createdAt: 1,
          },
        }
      );

      if (!user) {
        return res.status(404).json({
          success: false,
          message: 'User not found',
        });
      }

      res.status(200).json({
        success: true,
        user: toAdminUser(user),
      });
    } catch (error) {
      console.error('Get User Details Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to get user details',
      });
    }
  }
);

// Block User
app.patch(
  '/admin/users/:id/block',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid user ID',
        });
      }

      if (String(id) === String(req.user.id)) {
        return res.status(400).json({
          success: false,
          message: 'You cannot block your own account',
        });
      }

      const targetUser = await users.findOne(
        getUserIdFilter(id),
        { projection: { role: 1 } }
      );

      if (!targetUser) {
        return res.status(404).json({
          success: false,
          message: 'User not found',
        });
      }

      if (targetUser.role === 'admin') {
        return res.status(400).json({
          success: false,
          message: 'Admin accounts cannot be blocked',
        });
      }

      const result = await users.updateOne(
        getUserIdFilter(id),
        {
          $set: {
            isBlocked: true,
            blockedAt: new Date(),
            blockedBy: req.user.id,
          },
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({
          success: false,
          message: 'User not found',
        });
      }

      await sessions.deleteMany({
        $or: [
          { userId: targetUser._id },
          { userId: String(targetUser._id) },
        ],
      });

      res.status(200).json({
        success: true,
        message: 'User blocked successfully',
      });
    } catch (error) {
      console.error('Block User Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to block user',
      });
    }
  }
);

// Unblock User
app.patch(
  '/admin/users/:id/unblock',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid user ID',
        });
      }

      const result = await users.updateOne(
        getUserIdFilter(id),
        {
          $set: {
            isBlocked: false,
          },
          $unset: {
            blockedAt: '',
            blockedBy: '',
          },
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({
          success: false,
          message: 'User not found',
        });
      }

      res.status(200).json({
        success: true,
        message: 'User unblocked successfully',
      });
    } catch (error) {
      console.error('Unblock User Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to unblock user',
      });
    }
  }
);

// ADMIN: MANAGE SERVICES

// Get All Services
app.get(
  '/admin/services',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        search = '',
        category = '',
        status = '',
        isActive = '',
      } = req.query;

      const allowedStatuses = ['pending', 'approved', 'rejected'];

      if (status && !allowedStatuses.includes(status)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid service status',
        });
      }

      const filter = {};

      if (category) {
        filter.category = category;
      }

      if (status) {
        filter.status = status;
      }

      if (isActive !== '') {
        if (!['true', 'false'].includes(isActive)) {
          return res.status(400).json({
            success: false,
            message: 'Invalid active status',
          });
        }

        filter.isActive = isActive === 'true';
      }

      if (search.trim()) {
        const safeSearch = search.trim().replace(
          /[.*+?^${}()|[\]\\]/g,
          '\\$&'
        );

        filter.$or = [
          { title: { $regex: safeSearch, $options: 'i' } },
          { vendorName: { $regex: safeSearch, $options: 'i' } },
          { vendorEmail: { $regex: safeSearch, $options: 'i' } },
          { location: { $regex: safeSearch, $options: 'i' } },
        ];
      }

      const page = Math.max(
        Number.parseInt(req.query.page, 10) || 1,
        1
      );

      const limit = Math.min(
        Math.max(Number.parseInt(req.query.limit, 10) || 20, 1),
        100
      );

      const skip = (page - 1) * limit;

      const [result, totalServices] = await Promise.all([
        services
          .find(filter)
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .toArray(),

        services.countDocuments(filter),
      ]);

      res.status(200).json({
        success: true,
        totalServices,
        currentPage: page,
        totalPages: Math.ceil(totalServices / limit),
        services: result,
      });
    } catch (error) {
      console.error('Get Admin Services Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to get services',
      });
    }
  }
);

// Get Single Service
app.get(
  '/admin/services/:id',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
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
      });

      if (!service) {
        return res.status(404).json({
          success: false,
          message: 'Service not found',
        });
      }

      res.status(200).json({
        success: true,
        service,
      });
    } catch (error) {
      console.error('Get Admin Service Details Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to get service details',
      });
    }
  }
);

// Approve or Reject Service
app.patch(
  '/admin/services/:id/review',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      const { status } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid service ID',
        });
      }

      if (!['approved', 'rejected'].includes(status)) {
        return res.status(400).json({
          success: false,
          message: 'Status must be approved or rejected',
        });
      }

      const result = await services.updateOne(
        {
          _id: new ObjectId(id),
          status: 'pending',
        },
        {
          $set: {
            status,
            reviewedAt: new Date(),
            reviewedBy: req.user.id,
            updatedAt: new Date(),
          },
        }
      );

      if (result.matchedCount === 0) {
        const existingService = await services.findOne({
          _id: new ObjectId(id),
        });

        if (!existingService) {
          return res.status(404).json({
            success: false,
            message: 'Service not found',
          });
        }

        return res.status(400).json({
          success: false,
          message: 'Only pending services can be reviewed',
        });
      }

      res.status(200).json({
        success: true,
        message: `Service ${status} successfully`,
      });
    } catch (error) {
      console.error('Review Service Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to review service',
      });
    }
  }
);

// Change Service Active Status
app.patch(
  '/admin/services/:id/status',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      const { isActive } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid service ID',
        });
      }

      if (typeof isActive !== 'boolean') {
        return res.status(400).json({
          success: false,
          message: 'isActive must be true or false',
        });
      }

      const result = await services.updateOne(
        {
          _id: new ObjectId(id),
          status: 'approved',
        },
        {
          $set: {
            isActive,
            updatedAt: new Date(),
          },
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({
          success: false,
          message: 'Approved service not found',
        });
      }

      res.status(200).json({
        success: true,
        message: `Service ${isActive ? 'activated' : 'deactivated'} successfully`,
      });
    } catch (error) {
      console.error('Change Service Status Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to change service status',
      });
    }
  }
);

// Delete Service
app.delete(
  '/admin/services/:id',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid service ID',
        });
      }

      const result = await services.deleteOne({
        _id: new ObjectId(id),
      });

      if (result.deletedCount === 0) {
        return res.status(404).json({
          success: false,
          message: 'Service not found',
        });
      }

      res.status(200).json({
        success: true,
        message: 'Service deleted successfully',
      });
    } catch (error) {
      console.error('Delete Service Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to delete service',
      });
    }
  }
);

// SERVICES

// Get All Approved Services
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
          ...PUBLIC_SERVICE_FIELDS,
          vendor: {
            $map: {
              input: '$vendor',
              as: 'vendorUser',
              in: {
                name: '$$vendorUser.name',
                image: '$$vendorUser.image',
                businessName: '$$vendorUser.businessName',
              },
            },
          },
        },
      },
    ]).toArray();

    res.status(200).json({
      success: true,
      totalServices: result.length,
      services: result,
    });
  } catch (error) {
    console.error('Get Services Error:', error);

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

    const service = await services.findOne(
      {
        _id: new ObjectId(id),
        status: 'approved',
        isActive: true,
      },
      { projection: PUBLIC_SERVICE_FIELDS }
    );

    if (!service) {
      return res.status(404).json({
        success: false,
        message: 'Service not found or unavailable',
      });
    }

    let vendorId = service.vendorId;

    if (ObjectId.isValid(vendorId)) {
      vendorId = new ObjectId(vendorId);
    }

    const vendor = await users.findOne(
      { _id: vendorId },
      {
        projection: PUBLIC_VENDOR_FIELDS,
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

// BOOKINGS

// Create Booking - Customer Only
app.post(
  '/bookings',
  verifyAuth,
  requireRole('customer'),
  async (req, res) => {
    try {
      const {
        serviceId,
        eventDate,
        eventLocation,
        message,
      } = req.body;

      const normalizedEventDate = normalizeEventDate(eventDate);

      if (
        !serviceId ||
        !ObjectId.isValid(serviceId) ||
        !normalizedEventDate ||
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

      // A customer may book a service only once per event date. The unique
      // index on (customerId, serviceId, eventDate) makes concurrent requests
      // safe: the losing insert fails with code 11000 and is mapped to 409.
      const existingBooking = await bookings.findOne({
        customerId: req.user.id,
        serviceId,
        eventDate: normalizedEventDate,
      });

      if (existingBooking) {
        return res.status(409).json({
          success: false,
          message: DUPLICATE_BOOKING_MESSAGE,
        });
      }

      const newBooking = {
        serviceId,
        vendorId: String(service.vendorId),
        customerId: req.user.id,
        eventDate: normalizedEventDate,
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
      if (error && error.code === 11000) {
        return res.status(409).json({
          success: false,
          message: DUPLICATE_BOOKING_MESSAGE,
        });
      }

      console.error('Booking Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to submit booking',
      });
    }
  }
);

// Customer Bookings
app.get(
  '/bookings/my',
  verifyAuth,
  requireRole('customer'),
  async (req, res) => {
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
      console.error('Customer Bookings Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to get bookings',
      });
    }
  }
);

// Vendor Booking Requests
app.get(
  '/bookings/vendor',
  verifyAuth,
  requireRole('vendor'),
  async (req, res) => {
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
      console.error('Vendor Bookings Error:', error);

      res.status(500).json({
        success: false,
        message: 'Failed to get booking requests',
      });
    }
  }
);

// Start Server
app.listen(port, () => {
  console.log(`WedPlan server is running on port ${port}`);
});

export default app;