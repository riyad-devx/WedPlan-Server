import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import { MongoClient, ObjectId } from 'mongodb';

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

// MongoDB Connection
const client = new MongoClient(process.env.MONGODB_URI);

await client.connect();

console.log('Successfully connected to MongoDB!');

const database = client.db('wedplandb');

const users = database.collection('user');
const services = database.collection('services');
const bookings = database.collection('bookings');

// Find user by Better Auth ID
// Supports both MongoDB ObjectId and string IDs.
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

// Authentication Verification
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

    if (!sessionData?.user?.id) {
      return res.status(401).json({
        success: false,
        message: 'Unauthorized',
      });
    }

    // Get latest user data from MongoDB
    const dbUser = await users.findOne(
      getUserIdFilter(sessionData.user.id)
    );

    if (!dbUser) {
      return res.status(401).json({
        success: false,
        message: 'User account not found',
      });
    }

    // Blocked user protection
    if (dbUser.isBlocked === true) {
      return res.status(403).json({
        success: false,
        message: 'Your account has been blocked',
      });
    }

    // Use database role instead of session role
    req.user = {
      ...sessionData.user,
      role: dbUser.role,
      isBlocked: dbUser.isBlocked === true,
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

// Role Verification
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

// Admin Middleware
const requireAdmin = requireRole('admin');

// Home
app.get('/', (req, res) => {
  res.send('WedPlan server is running');
});

// =====================================
// ADMIN: MANAGE USERS
// =====================================

// Get All Users
// Search by name/email and filter by role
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

      // Pagination
      const page = Math.max(
        Number.parseInt(req.query.page, 10) || 1,
        1
      );

      const limit = Math.min(
        Math.max(Number.parseInt(req.query.limit, 10) || 20, 1),
        100
      );

      const skip = (page - 1) * limit;

      // Return only safe user fields
      const projection = {
        name: 1,
        email: 1,
        image: 1,
        role: 1,
        isBlocked: 1,
        businessName: 1,
        subscriptionPlan: 1,
        subscriptionExpiresAt: 1,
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
        users: result,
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

// Get Single User Details
app.get(
  '/admin/users/:id',
  verifyAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!id || id.length > 128) {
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
            subscriptionPlan: 1,
            subscriptionExpiresAt: 1,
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
        user,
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

      if (!id || id.length > 128) {
        return res.status(400).json({
          success: false,
          message: 'Invalid user ID',
        });
      }

      // Admin cannot block their own account
      if (String(id) === String(req.user.id)) {
        return res.status(400).json({
          success: false,
          message: 'You cannot block your own account',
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

      if (!id || id.length > 128) {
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

// =====================================
// ADMIN: MANAGE SERVICES
// =====================================

// Get All Services - Search and Filter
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

// Get Single Service Details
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

// Change Published Service Active Status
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

// Delete Inappropriate Service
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

// =====================================
// SERVICES
// =====================================

// Add Service - Vendor Only
app.post(
  '/services',
  verifyAuth,
  requireRole('vendor'),
  async (req, res) => {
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

      if (!Number.isFinite(Number(price)) || Number(price) < 0) {
        return res.status(400).json({
          success: false,
          message: 'Please provide a valid price',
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
  }
);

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

// =====================================
// BOOKINGS
// =====================================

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
        serviceId,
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
  }
);

// Customer's Bookings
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

// Vendor's Booking Requests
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

// =====================================
// START SERVER
// =====================================

app.listen(port, () => {
  console.log(`WedPlan server is running on port ${port}`);
});