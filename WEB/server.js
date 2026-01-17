import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import multer from 'multer';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';

// Import database functions
import { db } from '../src/db/index.js';
import { initSchema } from '../src/db/schema.js';
import {
    createOwner,
    getOwnerByEmail,
    getOwnerById,
    updateOwnerAccessStatus,
    emailExists,
    usernameExists
} from '../src/db/owner.js';
import {
    listProductsPaged,
    createProduct,
    getProduct,
    updateProduct,
    deactivateProduct
} from '../src/db/product.js';
import {
    createVariant,
    listVariantsByProduct,
    getVariant,
    updateVariant,
    deactivateVariant
} from '../src/db/variant.js';
import { addStockBulk, getStockCount } from '../src/db/stock.js';
import { getBotStats } from '../src/db/statistic.js';
import { getSetting, setSetting } from '../src/db/settings.js';
import { allUserIdsBroadcastable } from '../src/db/user.js';
import { getBalance, addBalance, deductBalance } from '../src/db/balance.js';
import { createDeposit } from '../src/db/deposit.js';
import { payUrl, transactionDetail } from '../src/services/pakasir.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load environment variables
dotenv.config({ path: path.join(__dirname, '..', '.env') });

const app = express();
const PORT = process.env.WEB_PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this-in-production';

// Initialize database
initSchema();

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// File upload configuration
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, path.join(__dirname, 'uploads'));
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
    }
});
const upload = multer({ storage });

// Auth middleware
const authenticate = (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'No token provided' });
    }

    const token = authHeader.substring(7);
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.userId = decoded.userId;
        req.ownerId = decoded.ownerId;
        next();
    } catch (error) {
        return res.status(401).json({ error: 'Invalid token' });
    }
};

// Check if owner has active access
const checkAccess = (req, res, next) => {
    const owner = getOwnerById(req.ownerId);
    if (!owner || owner.access_status !== 'ACTIVE') {
        return res.status(403).json({ error: 'Access denied. Please purchase owner access.' });
    }
    next();
};

// ============= AUTH ROUTES =============

// Register
app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;

        // Validation
        if (!username || !email || !password) {
            return res.status(400).json({ error: 'All fields are required' });
        }

        if (password.length < 6) {
            return res.status(400).json({ error: 'Password must be at least 6 characters' });
        }

        // Check if email or username exists
        if (emailExists(email)) {
            return res.status(400).json({ error: 'Email already registered' });
        }

        if (usernameExists(username)) {
            return res.status(400).json({ error: 'Username already taken' });
        }

        // Hash password
        const passwordHash = await bcrypt.hash(password, 10);

        // Create owner
        const ownerId = createOwner(username, email, passwordHash);

        res.status(201).json({
            message: 'Registration successful',
            ownerId,
            requiresPurchase: true
        });
    } catch (error) {
        console.error('Register error:', error);
        res.status(500).json({ error: 'Registration failed' });
    }
});

// Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password required' });
        }

        const owner = getOwnerByEmail(email);
        if (!owner) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const isValid = await bcrypt.compare(password, owner.password_hash);
        if (!isValid) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        // Generate JWT token
        const token = jwt.sign(
            { ownerId: owner.id, userId: owner.id, email: owner.email },
            JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.json({
            token,
            owner: {
                id: owner.id,
                username: owner.username,
                email: owner.email,
                accessStatus: owner.access_status
            }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Login failed' });
    }
});

// Get current user
app.get('/api/auth/me', authenticate, (req, res) => {
    try {
        const owner = getOwnerById(req.ownerId);
        if (!owner) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json({
            id: owner.id,
            username: owner.username,
            email: owner.email,
            accessStatus: owner.access_status,
            purchasedAt: owner.purchased_at,
            expiresAt: owner.expires_at
        });
    } catch (error) {
        console.error('Get me error:', error);
        res.status(500).json({ error: 'Failed to get user info' });
    }
});

// ============= PROFILE ROUTES =============

// Get current user profile
app.get('/api/profile', authenticate, checkAccess, (req, res) => {
    try {
        const owner = getOwnerById(req.ownerId);
        if (!owner) {
            return res.status(404).json({ error: 'User not found' });
        }

        // Return safe profile data (exclude password)
        res.json({
            email: owner.email,
            full_name: owner.full_name || '',
            whatsapp: owner.whatsapp || '',
            last_login: owner.last_login || owner.created_at,
            created_at: owner.created_at
        });
    } catch (error) {
        console.error('Get profile error:', error);
        res.status(500).json({ error: 'Failed to load profile' });
    }
});

// Update user profile
app.put('/api/profile', authenticate, checkAccess, (req, res) => {
    try {
        const { full_name, whatsapp } = req.body;

        // Update owner profile
        db.prepare(`
            UPDATE owners 
            SET full_name = ?, whatsapp = ?
            WHERE id = ?
        `).run(full_name || null, whatsapp || null, req.ownerId);

        res.json({ message: 'Profile updated successfully' });
    } catch (error) {
        console.error('Update profile error:', error);
        res.status(500).json({ error: 'Failed to update profile' });
    }
});

// Change password
app.post('/api/profile/change-password', authenticate, checkAccess, async (req, res) => {
    try {
        const { current_password, new_password } = req.body;

        if (!current_password || !new_password) {
            return res.status(400).json({ error: 'Current and new password required' });
        }

        if (new_password.length < 6) {
            return res.status(400).json({ error: 'New password must be at least 6 characters' });
        }

        const owner = getOwnerById(req.ownerId);
        if (!owner) {
            return res.status(404).json({ error: 'User not found' });
        }

        // Verify current password
        const isValid = await bcrypt.compare(current_password, owner.password_hash);
        if (!isValid) {
            return res.status(401).json({ error: 'Current password is incorrect' });
        }

        // Hash new password
        const hashedPassword = await bcrypt.hash(new_password, 10);

        // Update password
        db.prepare('UPDATE owners SET password_hash = ? WHERE id = ?')
            .run(hashedPassword, req.ownerId);

        res.json({ message: 'Password changed successfully' });
    } catch (error) {
        console.error('Change password error:', error);
        res.status(500).json({ error: 'Failed to change password' });
    }
});

// ============= PURCHASE ACCESS ROUTES =============

// Create payment for owner access
app.post('/api/purchase/create', authenticate, async (req, res) => {
    try {
        const { amount } = req.body;
        const owner = getOwnerById(req.ownerId);

        if (!owner) {
            return res.status(404).json({ error: 'Owner not found' });
        }

        // Check if already has active access
        if (owner.access_status === 'ACTIVE') {
            return res.status(400).json({ error: 'You already have active access' });
        }

        // Generate unique order ID
        const orderId = `OWN-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;

        // Get Pakasir config
        const slug = process.env.PAKASIR_SLUG;
        const apiKey = process.env.PAKASIR_API_KEY;

        if (!slug || !apiKey) {
            return res.status(500).json({ error: 'Payment gateway not configured' });
        }

        // Create payment URL
        const paymentUrl = await payUrl({
            slug,
            apiKey,
            amount,
            orderId,
            customerName: owner.username,
            customerEmail: owner.email
        });

        // Store payment info in deposits table (reuse existing structure)
        const depositId = createDeposit(owner.id, orderId, amount, paymentUrl);

        res.json({
            orderId,
            paymentUrl,
            amount,
            depositId
        });
    } catch (error) {
        console.error('Create purchase error:', error);
        res.status(500).json({ error: 'Failed to create payment' });
    }
});

// Check payment status
app.post('/api/purchase/check', authenticate, async (req, res) => {
    try {
        const { orderId, amount } = req.body;

        const slug = process.env.PAKASIR_SLUG;
        const apiKey = process.env.PAKASIR_API_KEY;

        if (!slug || !apiKey) {
            return res.status(500).json({ error: 'Payment gateway not configured' });
        }

        const detail = await transactionDetail({ slug, apiKey, amount, orderId });

        if (!detail) {
            return res.json({ status: 'PENDING' });
        }

        const tx = detail?.transaction || detail?.payment || detail?.data || null;
        const status = String(tx?.status || '').toLowerCase();

        if (status === 'completed') {
            // Activate owner access
            updateOwnerAccessStatus(req.ownerId, 'ACTIVE');
            return res.json({ status: 'PAID', message: 'Payment successful! Access granted.' });
        }

        res.json({ status: 'PENDING' });
    } catch (error) {
        console.error('Check payment error:', error);
        res.status(500).json({ error: 'Failed to check payment status' });
    }
});

// ============= PRODUCT ROUTES =============

app.get('/api/products', authenticate, checkAccess, (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const pageSize = parseInt(req.query.pageSize) || 10;
        const result = listProductsPaged(page, pageSize);
        res.json(result);
    } catch (error) {
        console.error('List products error:', error);
        res.status(500).json({ error: 'Failed to fetch products' });
    }
});

app.post('/api/products', authenticate, checkAccess, (req, res) => {
    try {
        const { name } = req.body;
        if (!name) {
            return res.status(400).json({ error: 'Product name required' });
        }
        const productId = createProduct(name);
        res.status(201).json({ productId, name });
    } catch (error) {
        console.error('Create product error:', error);
        res.status(500).json({ error: 'Failed to create product' });
    }
});

app.put('/api/products/:id', authenticate, checkAccess, (req, res) => {
    try {
        const { name } = req.body;
        const productId = parseInt(req.params.id);

        if (!name) {
            return res.status(400).json({ error: 'Product name required' });
        }

        updateProduct(productId, name);
        res.json({ message: 'Product updated' });
    } catch (error) {
        console.error('Update product error:', error);
        res.status(500).json({ error: 'Failed to update product' });
    }
});

app.delete('/api/products/:id', authenticate, checkAccess, (req, res) => {
    try {
        const productId = parseInt(req.params.id);
        deactivateProduct(productId);
        res.json({ message: 'Product deleted' });
    } catch (error) {
        console.error('Delete product error:', error);
        res.status(500).json({ error: 'Failed to delete product' });
    }
});

// ============= VARIANT ROUTES =============

app.get('/api/variants/:productId', authenticate, checkAccess, (req, res) => {
    try {
        const productId = parseInt(req.params.productId);
        const variants = listVariantsByProduct(productId);
        res.json(variants);
    } catch (error) {
        console.error('List variants error:', error);
        res.status(500).json({ error: 'Failed to fetch variants' });
    }
});

app.post('/api/variants', authenticate, checkAccess, (req, res) => {
    try {
        const { productId, name, price } = req.body;

        if (!productId || !name || !price) {
            return res.status(400).json({ error: 'Product ID, name, and price required' });
        }

        const variantId = createVariant(productId, name, parseInt(price));
        res.status(201).json({ variantId, name, price });
    } catch (error) {
        console.error('Create variant error:', error);
        res.status(500).json({ error: 'Failed to create variant' });
    }
});

app.put('/api/variants/:id', authenticate, checkAccess, (req, res) => {
    try {
        const variantId = parseInt(req.params.id);
        const { name, price } = req.body;

        if (!name || !price) {
            return res.status(400).json({ error: 'Name and price required' });
        }

        updateVariant(variantId, name, parseInt(price));
        res.json({ message: 'Variant updated' });
    } catch (error) {
        console.error('Update variant error:', error);
        res.status(500).json({ error: 'Failed to update variant' });
    }
});

app.delete('/api/variants/:id', authenticate, checkAccess, (req, res) => {
    try {
        const variantId = parseInt(req.params.id);
        deactivateVariant(variantId);
        res.json({ message: 'Variant deleted' });
    } catch (error) {
        console.error('Delete variant error:', error);
        res.status(500).json({ error: 'Failed to delete variant' });
    }
});

// ============= STOCK ROUTES =============

app.post('/api/stock', authenticate, checkAccess, (req, res) => {
    try {
        const { variantId, items } = req.body;

        if (!variantId || !items || !Array.isArray(items)) {
            return res.status(400).json({ error: 'Variant ID and items array required' });
        }

        const count = addStockBulk(variantId, items);
        res.status(201).json({ message: `Added ${count} stock items`, count });
    } catch (error) {
        console.error('Add stock error:', error);
        res.status(500).json({ error: 'Failed to add stock' });
    }
});

app.get('/api/stock/:variantId', authenticate, checkAccess, (req, res) => {
    try {
        const variantId = parseInt(req.params.variantId);
        const count = getStockCount(variantId);
        res.json({ variantId, count });
    } catch (error) {
        console.error('Get stock error:', error);
        res.status(500).json({ error: 'Failed to get stock count' });
    }
});

// ============= STATISTICS ROUTES =============

app.get('/api/stats', authenticate, checkAccess, (req, res) => {
    try {
        const stats = getBotStats();
        res.json(stats);
    } catch (error) {
        console.error('Get stats error:', error);
        res.status(500).json({ error: 'Failed to fetch statistics' });
    }
});

// ============= USER MANAGEMENT ROUTES =============

app.get('/api/users', authenticate, checkAccess, (req, res) => {
    try {
        const users = db.prepare(`
      SELECT user_id, username, created_at
      FROM users
      ORDER BY created_at DESC
    `).all();

        // Get balance for each user
        const usersWithBalance = users.map(user => ({
            ...user,
            balance: getBalance(user.user_id)
        }));

        res.json(usersWithBalance);
    } catch (error) {
        console.error('Get users error:', error);
        res.status(500).json({ error: 'Failed to fetch users' });
    }
});

app.post('/api/users/:userId/balance', authenticate, checkAccess, (req, res) => {
    try {
        const userId = parseInt(req.params.userId);
        const { amount, action } = req.body;

        if (!amount || !action) {
            return res.status(400).json({ error: 'Amount and action required' });
        }

        if (action === 'add') {
            addBalance(userId, amount);
        } else if (action === 'deduct') {
            const success = deductBalance(userId, amount);
            if (!success) {
                return res.status(400).json({ error: 'Insufficient balance' });
            }
        } else {
            return res.status(400).json({ error: 'Invalid action' });
        }

        const newBalance = getBalance(userId);
        res.json({ message: 'Balance updated', balance: newBalance });
    } catch (error) {
        console.error('Update balance error:', error);
        res.status(500).json({ error: 'Failed to update balance' });
    }
});

// ============= SETTINGS ROUTES =============

app.get('/api/settings/:key', authenticate, checkAccess, (req, res) => {
    try {
        const value = getSetting(req.params.key);
        res.json({ key: req.params.key, value });
    } catch (error) {
        console.error('Get setting error:', error);
        res.status(500).json({ error: 'Failed to fetch setting' });
    }
});

app.post('/api/settings', authenticate, checkAccess, (req, res) => {
    try {
        const { key, value } = req.body;

        if (!key || value === undefined) {
            return res.status(400).json({ error: 'Key and value required' });
        }

        setSetting(key, value);
        res.json({ message: 'Setting updated' });
    } catch (error) {
        console.error('Update setting error:', error);
        res.status(500).json({ error: 'Failed to update setting' });
    }
});

// Upload welcome media
app.post('/api/settings/upload-welcome', authenticate, checkAccess, upload.single('media'), (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ error: 'No file uploaded' });
        }

        const filePath = `/uploads/${req.file.filename}`;
        const mediaType = req.file.mimetype.startsWith('image/') ? 'photo' : 'video';

        // Store file path in settings
        setSetting('admin_welcome_type', mediaType);
        setSetting('admin_welcome_value', filePath);
        setSetting('admin_welcome_caption', req.body.caption || '');

        res.json({
            message: 'Welcome media uploaded',
            filePath,
            mediaType
        });
    } catch (error) {
        console.error('Upload welcome error:', error);
        res.status(500).json({ error: 'Failed to upload media' });
    }
});

// Upload logo
app.post('/api/settings/upload-logo', authenticate, checkAccess, upload.single('logo'), (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ error: 'No file uploaded' });
        }

        const filePath = `/uploads/${req.file.filename}`;
        setSetting('invoice_logo', filePath);

        res.json({
            message: 'Logo uploaded',
            filePath
        });
    } catch (error) {
        console.error('Upload logo error:', error);
        res.status(500).json({ error: 'Failed to upload logo' });
    }
});
import { createBroadcast } from '../src/db/broadcast.js';

// ============= BROADCAST ROUTES =============

// Text broadcast
app.post('/api/broadcast', authenticate, checkAccess, async (req, res) => {
    try {
        const { message, preview } = req.body;

        if (!message) {
            return res.status(400).json({ error: 'Message required' });
        }

        const userIds = allUserIdsBroadcastable();

        // Save to database queue
        const broadcastId = createBroadcast({
            type: 'text',
            message,
            previewMode: preview || false
        });

        console.log(`📤 Text broadcast #${broadcastId} queued`);

        res.json({
            message: 'Broadcast queued',
            recipientCount: preview ? 1 : userIds.length,
            broadcastId
        });
    } catch (error) {
        console.error('Broadcast error:', error);
        res.status(500).json({ error: 'Failed to queue broadcast' });
    }
});

// Broadcast with media (photo/video/document)
app.post('/api/broadcast/media', authenticate, checkAccess, upload.single('media'), async (req, res) => {
    try {
        const { caption, type, preview } = req.body;
        const file = req.file;

        if (!file) {
            return res.status(400).json({ error: 'Media file required' });
        }

        if (!['photo', 'video', 'document'].includes(type)) {
            return res.status(400).json({ error: 'Invalid media type' });
        }

        const userIds = allUserIdsBroadcastable();
        const mediaPath = path.join(__dirname, 'uploads', file.filename);

        // Save to database queue
        const broadcastId = createBroadcast({
            type,
            message: caption || '',
            mediaPath,
            previewMode: preview === 'true'
        });

        console.log(`📤 ${type.toUpperCase()} broadcast #${broadcastId} queued`);

        res.json({
            message: preview === 'true' ? 'Preview queued' : 'Broadcast queued',
            recipientCount: preview === 'true' ? 1 : userIds.length,
            broadcastId
        });
    } catch (error) {
        console.error('Broadcast media error:', error);
        res.status(500).json({ error: 'Failed to queue broadcast' });
    }
});

// ============= INVOICE GROUP ROUTES =============

app.get('/api/invoice-group', authenticate, checkAccess, (req, res) => {
    try {
        const groupId = process.env.INVOICE_GROUP_ID || '';
        res.json({ groupId });
    } catch (error) {
        console.error('Get invoice group error:', error);
        res.status(500).json({ error: 'Failed to fetch invoice group' });
    }
});

app.post('/api/invoice-group', authenticate, checkAccess, (req, res) => {
    try {
        const { groupId } = req.body;

        if (!groupId) {
            return res.status(400).json({ error: 'Group ID required' });
        }

        // Note: This would need to update .env file
        // For now, store in settings table
        setSetting('INVOICE_GROUP_ID', groupId);

        res.json({ message: 'Invoice group updated' });
    } catch (error) {
        console.error('Update invoice group error:', error);
        res.status(500).json({ error: 'Failed to update invoice group' });
    }
});

// Start server
app.listen(PORT, () => {
    console.log(`🌐 Web panel running on http://localhost:${PORT}`);
    console.log(`📊 API available at http://localhost:${PORT}/api`);
});
