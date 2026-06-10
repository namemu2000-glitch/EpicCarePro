const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();

// جدران الحماية الأساسية
app.use(helmet());
app.use(cors());
app.use(express.json());

// 1. طبقة الـ Rate Limiting لحماية السيرفر من هجمات الغمر والـ DDoS
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 دقيقة
    max: 100, // الحد الأقصى 100 طلب من كل جهاز
    message: { error: "لقد تجاوزت حد الطلبات المسموح بها! يرجى المحاولة لاحقاً." }
});
app.use('/api/', limiter);

// 2. مصفوفات مؤقتة في الذاكرة (قاعدة بيانات محلية فورية للـ Pic Care Pro)
const users = []; 
const epcCodes = [
    { code: "EPC-DOCTOR-2026", role: "DOCTOR", isUsed: false },
    { code: "EPC-CLINIC-2026", role: "CLINIC", isUsed: false }
];

const JWT_SECRET = process.env.JWT_SECRET || "SUPER_SECRET_KEY_FOR_PIC_CARE_PRO";

// ==========================================
// 3. طبقات التحقق (Middlewares)
// ==========================================
const protect = (req, res, next) => {
    let token;
    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
        token = req.headers.authorization.split(' ')[1];
    }
    if (!token) {
        return res.status(401).json({ error: "غير مصرح لك بالدخول، التوكن مفقود!" });
    }
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded; 
        next();
    } catch (error) {
        return res.status(401).json({ error: "التوكن غير صالح أو منتهي الصلاحية!" });
    }
};

const restrictTo = (...roles) => {
    return (req, res, next) => {
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ error: "ليس لديك الصلاحية للوصول إلى هذا المكان!" });
        }
        next();
    };
};

// ==========================================
// 4. نظام تسجيل الحساب والـ EPC وتصاريح الدخول
// ==========================================

// إنشاء حساب محمي ومفعل بـ EPC
// مسار تسجيل الدخول الآمن والمعدل 100%
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        // 1. التأكد من إدخال البيانات أولاً
        if (!email || !password) {
            return res.status(400).json({ error: "الرجاء إدخال البريد الإلكتروني وكلمة المرور" });
        }

        // 2. البحث عن المستخدم بالإيميل بدقة (تحويل الأحرف لصغيرة لتفادي المشاكل)
        const user = users.find(u => u.email.toLowerCase() === email.toLowerCase());
        
        // ❌ إذا لم يجد الإيميل في قاعدة البيانات، يطرد المخترق فوراً ولا يكمل!
        if (!user) {
            return res.status(401).json({ error: "البريد الإلكتروني أو كلمة المرور غير صحيحة" });
        }

        // 3. إذا وجد الإيميل، الآن نقوم بفحص الباسورد المشفر
        const isPasswordValid = await bcrypt.compare(password, user.password);
        
        // ❌ إذا كان الباسورد خطأ، يطرده فوراً
        if (!isPasswordValid) {
            return res.status(401).json({ error: "البريد الإلكتروني أو كلمة المرور غير صحيحة" });
        }

        // 4. توليد التوكن المحمي بعد نجاح الخطوتين
        const token = jwt.sign(
            { id: user.id, role: user.role },
            JWT_SECRET,
            { expiresIn: '8h' }
        );

        // إرجاع النتيجة
        res.status(200).json({ status: "success", token });

    } catch (error) {
        res.status(500).json({ error: "حدث خطأ داخل السيرفر أثناء تسجيل الدخول" });
    }
});
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = users.find(u => u.email === email);
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ error: "البريد الإلكتروني أو كلمة المرور غير صحيحة" });
        }

        const token = jwt.sign(
            { id: user.id, role: user.role },
            JWT_SECRET,
            { expiresIn: '8h' }
        );

        res.status(200).json({ status: "success", token });
    } catch (error) {
        res.status(500).json({ error: "حدث خطأ أثناء تسجيل الدخول" });
    }
});

// ==========================================
// 5. المسارات المحمية حسب الأدوار (Protected Routes)
// ==========================================
app.get('/api/doctor/dashboard', protect, restrictTo('DOCTOR', 'ADMIN'), (req, res) => {
    res.json({ message: "أهلاً بك يا دكتور في لوحة التحكم المحمية الخاصة بك وبمرضاك!" });
});

app.get('/api/clinic/manage', protect, restrictTo('CLINIC', 'ADMIN'), (req, res) => {
    res.json({ message: "أهلاً بك في نظام إدارة العيادة المحمي!" });
});

// تشغيل السيرفر بأمان
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`[SECURE] Pic Care Pro Security Layer Is Running On Port: ${PORT}`);
});