import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  PasscodeRateLimiter,
  hashPasscode,
  isValidSixDigitPasscode,
  signSessionToken,
  verifyPasscodeHash,
  verifySessionToken,
  type SessionPayload,
} from './server/authLogic.ts';
import { CleanLoopStore, UPLOADS_DIR } from './server/store.ts';
import {
  isValidUploadedPhotoUrl,
  normalizeImageMimeType,
  stripBase64DataUrlPrefix,
} from './server/supabaseSchema.ts';
import {
  CIVIC_CATEGORIES,
  type CivicCategory,
  type ReportStatus,
  type UserRole,
} from './src/types/civic.ts';
import {
  buildReportsCsv,
  canRoleSetStatus,
  generateTrackingId,
  validateMobilePair,
  validateReporterName,
} from './src/utils/civicLogic.ts';

const PORT = Number(process.env.PORT) || 3000;
const isProduction =
  process.env.NODE_ENV === 'production' ||
  (process.env.NODE_ENV !== 'development' && Boolean(process.env.K_SERVICE));
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const VALID_CATEGORIES = new Set<string>(CIVIC_CATEGORIES.map((c) => c.name));
const ALLOWED_IMAGE_MIME = new Set(['image/jpeg', 'image/png', 'image/webp']);
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

const store = new CleanLoopStore();
const authRateLimiter = new PasscodeRateLimiter({
  maxFailures: 5,
  lockoutMs: 15 * 60 * 1000,
  windowMs: 15 * 60 * 1000,
});
const historyRateLimiter = new PasscodeRateLimiter({
  maxFailures: 8,
  lockoutMs: 10 * 60 * 1000,
  windowMs: 10 * 60 * 1000,
});

interface AuthenticatedRequest extends Request {
  auth?: SessionPayload;
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || '127.0.0.1';
}

function getEnvPasscodeHash(role: UserRole): string | undefined {
  if (role === 'admin') {
    return process.env.ADMIN_PASSCODE_HASH?.trim() || undefined;
  }
  return process.env.GCC_PASSCODE_HASH?.trim() || undefined;
}

function requireAuth(allowedRoles?: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const session = verifySessionToken(token, SESSION_SECRET);
    if (!session) {
      res.status(401).json({ error: 'Session invalid or expired. Please log in again.' });
      return;
    }

    if (allowedRoles && !allowedRoles.includes(session.sub)) {
      res.status(403).json({ error: 'Insufficient role permissions for this operation.' });
      return;
    }

    req.auth = session;
    next();
  };
}

async function createApp() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '16mb' }));

  // Serve locally uploaded files safely when Supabase Storage key is not yet configured
  app.get('/uploads/:filename', (req, res) => {
    const safeName = path.basename(req.params.filename);
    const fullPath = path.resolve(UPLOADS_DIR, safeName);
    if (!fullPath.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(fullPath)) {
      res.status(404).json({ error: 'Image not found' });
      return;
    }
    res.sendFile(fullPath);
  });

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, supabaseConnected: store.isSupabaseConnected() });
  });

  // Auth status: tells UI whether server env/claimed passcode hashes are configured (never exposes secrets)
  app.get('/api/auth/status', async (_req, res) => {
    const adminEnvHash = getEnvPasscodeHash('admin');
    const gccEnvHash = getEnvPasscodeHash('gcc_admin');
    const [adminStored, gccStored] = await Promise.all([
      adminEnvHash ? Promise.resolve('env') : store.getStoredPasscodeHash('admin'),
      gccEnvHash ? Promise.resolve('env') : store.getStoredPasscodeHash('gcc_admin'),
    ]);

    res.json({
      adminConfigured: Boolean(adminEnvHash || adminStored),
      gccConfigured: Boolean(gccEnvHash || gccStored),
      supabaseConnected: store.isSupabaseConnected(),
    });
  });

  // One-time bootstrap route ONLY when env passcode hash is unset and no stored hash exists yet
  app.post('/api/auth/setup-passcode', async (req, res) => {
    const { role, passcode, gccAdminId } = req.body ?? {};
    if (role !== 'admin' && role !== 'gcc_admin') {
      res.status(400).json({ error: 'Invalid role.' });
      return;
    }
    if (typeof passcode !== 'string' || !isValidSixDigitPasscode(passcode)) {
      res.status(400).json({ error: 'Passcode must be exactly 6 digits.' });
      return;
    }

    const envHash = getEnvPasscodeHash(role);
    const existingHash = await store.getStoredPasscodeHash(role);
    if (envHash || existingHash) {
      res.status(409).json({ error: 'Passcode is already configured on the server.' });
      return;
    }

    const hash = hashPasscode(passcode);
    await store.saveStoredPasscodeHash(role, hash);

    let displayName = role === 'admin' ? 'Platform Admin' : 'GCC Zonal Administrator';
    if (role === 'gcc_admin' && typeof gccAdminId === 'string' && gccAdminId) {
      const staff = await store.listStaff();
      const matched = staff.gccAdmins.find((a) => a.id === gccAdminId);
      if (matched) displayName = matched.name;
    }

    const session = signSessionToken(
      { sub: role, displayName, ...(gccAdminId ? { gccAdminId } : {}) },
      SESSION_SECRET
    );
    res.status(201).json({
      token: session.token,
      role,
      displayName,
      gccAdminId,
      expiresAt: session.expiresAt,
    });
  });

  // Server-side 6-digit passcode verification with rate limiting & temporary lockout
  app.post('/api/auth/login', async (req, res) => {
    const { role, passcode, gccAdminId } = req.body ?? {};
    if (role !== 'admin' && role !== 'gcc_admin') {
      res.status(400).json({ error: 'Invalid role.' });
      return;
    }

    const clientKey = `${getClientIp(req)}:${role}`;
    const gate = authRateLimiter.check(clientKey);
    if (!gate.allowed) {
      res.status(429).json({
        error: `Too many failed login attempts. Try again in ${Math.ceil(gate.retryAfterSeconds / 60)} minute(s).`,
        retryAfterSeconds: gate.retryAfterSeconds,
      });
      return;
    }

    if (typeof passcode !== 'string' || !isValidSixDigitPasscode(passcode)) {
      const fail = authRateLimiter.recordFailure(clientKey);
      res.status(fail.locked ? 429 : 400).json({
        error: fail.locked
          ? 'Too many incorrect passcode attempts. Temporarily locked for 15 minutes.'
          : `Enter a valid 6-digit passcode. ${fail.remainingAttempts} attempt(s) remaining.`,
        remainingAttempts: fail.remainingAttempts,
        retryAfterSeconds: fail.retryAfterSeconds,
      });
      return;
    }

    const envHash = getEnvPasscodeHash(role);
    const storedHash = await store.getStoredPasscodeHash(role);
    const targetHash = envHash || storedHash;

    if (!targetHash) {
      res.status(428).json({
        error: 'Server passcode not configured yet. Please initialize the 6-digit passcode.',
        needsSetup: true,
      });
      return;
    }

    const valid = verifyPasscodeHash(passcode, targetHash);

    if (!valid) {
      const fail = authRateLimiter.recordFailure(clientKey);
      res.status(fail.locked ? 429 : 401).json({
        error: fail.locked
          ? 'Too many incorrect passcode attempts. Temporarily locked for 15 minutes.'
          : `Incorrect 6-digit passcode. ${fail.remainingAttempts} attempt(s) remaining.`,
        remainingAttempts: fail.remainingAttempts,
        retryAfterSeconds: fail.retryAfterSeconds,
      });
      return;
    }

    authRateLimiter.reset(clientKey);

    let displayName = role === 'admin' ? 'Platform Admin' : 'GCC Zonal Administrator';
    if (role === 'gcc_admin' && typeof gccAdminId === 'string' && gccAdminId) {
      const staff = await store.listStaff();
      const matched = staff.gccAdmins.find((a) => a.id === gccAdminId);
      if (matched) displayName = matched.name;
    }

    const session = signSessionToken(
      { sub: role, displayName, ...(gccAdminId ? { gccAdminId } : {}) },
      SESSION_SECRET
    );

    res.json({
      token: session.token,
      role,
      displayName,
      gccAdminId,
      expiresAt: session.expiresAt,
    });
  });

  app.get('/api/auth/me', requireAuth(), (req: AuthenticatedRequest, res) => {
    res.json({
      role: req.auth!.sub,
      displayName: req.auth!.displayName,
      gccAdminId: req.auth!.gccAdminId,
      expiresAt: new Date(req.auth!.exp * 1000).toISOString(),
    });
  });

  // Upload image (supports Supabase Storage or secure local .data/uploads fallback)
  app.post('/api/upload', async (req, res) => {
    try {
      const { filename, mimeType, dataBase64, folder } = req.body ?? {};
      const normalizedMime = normalizeImageMimeType(mimeType, filename);
      if (!ALLOWED_IMAGE_MIME.has(normalizedMime)) {
        res.status(400).json({ error: 'Only JPEG, PNG, or WEBP images are supported.' });
        return;
      }
      if (typeof dataBase64 !== 'string' || !dataBase64) {
        res.status(400).json({ error: 'Image payload is required.' });
        return;
      }

      const cleanBase64 = stripBase64DataUrlPrefix(dataBase64);
      const buffer = Buffer.from(cleanBase64, 'base64');
      if (buffer.length === 0 || buffer.length > MAX_UPLOAD_BYTES) {
        res.status(400).json({ error: 'Image size must be between 1 byte and 10MB.' });
        return;
      }

      const targetFolder = folder === 'after' ? 'after' : 'before';
      const url = await store.uploadImage(buffer, normalizedMime, targetFolder);
      res.status(201).json({ url });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || 'Image upload failed.' });
    }
  });

  // Public reports feed (mobile numbers masked)
  app.get('/api/reports', async (req, res) => {
    try {
      let reports = await store.listReports(false);
      const { category, status, ward, q } = req.query;

      if (typeof category === 'string' && category && category !== 'All') {
        reports = reports.filter((r) => r.category === category);
      }
      if (typeof status === 'string' && status && status !== 'All') {
        reports = reports.filter((r) => r.status === status);
      }
      if (typeof ward === 'string' && ward && ward !== 'All') {
        reports = reports.filter((r) => r.ward === ward);
      }
      if (typeof q === 'string' && q.trim()) {
        const needle = q.trim().toLowerCase();
        reports = reports.filter(
          (r) =>
            r.tracking_id.toLowerCase().includes(needle) ||
            r.title.toLowerCase().includes(needle) ||
            r.ward.toLowerCase().includes(needle) ||
            r.address.toLowerCase().includes(needle) ||
            r.location.toLowerCase().includes(needle)
        );
      }

      res.json({ reports });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || 'Failed to load reports.' });
    }
  });

  // Track single complaint by reference ID
  app.get('/api/reports/track/:trackingId', async (req, res) => {
    try {
      const report = await store.getReportByTrackingId(req.params.trackingId, false);
      if (!report) {
        res.status(404).json({ error: 'No complaint found with that Tracking ID.' });
        return;
      }
      res.json({ report });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || 'Tracking lookup failed.' });
    }
  });

  // Secure mobile-number complaint history lookup: requires BOTH mobile number and one matching tracking ID
  app.post('/api/reports/history', async (req, res) => {
    const rateKey = `${getClientIp(req)}:history`;
    const gate = historyRateLimiter.check(rateKey);
    if (!gate.allowed) {
      res.status(429).json({
        error: `Too many lookup attempts. Try again in ${Math.ceil(gate.retryAfterSeconds / 60)} minute(s).`,
      });
      return;
    }

    const { mobileNumber, trackingId } = req.body ?? {};
    if (typeof mobileNumber !== 'string' || typeof trackingId !== 'string' || !trackingId.trim()) {
      res.status(400).json({
        error: 'Both your mobile number and at least one complaint Tracking ID are required.',
      });
      return;
    }

    const mobileCheck = validateMobilePair(mobileNumber, mobileNumber);
    if (!mobileCheck.valid) {
      res.status(400).json({ error: mobileCheck.error });
      return;
    }

    const reports = await store.getReportsByVerifiedMobileAndTracking(
      mobileCheck.normalized,
      trackingId
    );
    if (!reports) {
      historyRateLimiter.recordFailure(rateKey);
      res.status(404).json({
        error: 'No complaint history matched that mobile number and Tracking ID combination.',
      });
      return;
    }

    historyRateLimiter.reset(rateKey);
    res.json({ reports });
  });

  // Public complaint submission (no account or OTP required)
  app.post('/api/reports', async (req, res) => {
    try {
      const {
        title,
        description,
        category,
        location,
        ward,
        address,
        latitude,
        longitude,
        before_photo_url,
        reporter_name,
        mobile_number,
        confirm_mobile_number,
      } = req.body ?? {};

      if (typeof title !== 'string' || title.trim().length < 4) {
        res.status(400).json({ error: 'Please provide a brief complaint title (at least 4 characters).' });
        return;
      }
      if (typeof description !== 'string' || description.trim().length < 8) {
        res.status(400).json({ error: 'Please provide a clear description (at least 8 characters).' });
        return;
      }
      if (typeof category !== 'string' || !VALID_CATEGORIES.has(category)) {
        res.status(400).json({ error: 'Please select a valid civic category.' });
        return;
      }
      if (typeof address !== 'string' || address.trim().length < 4) {
        res.status(400).json({ error: 'Please provide the street address or landmark.' });
        return;
      }
      if (typeof before_photo_url !== 'string' || !before_photo_url.trim()) {
        res.status(400).json({ error: 'Please upload a photograph of the civic issue.' });
        return;
      }
      if (!isValidUploadedPhotoUrl(before_photo_url)) {
        res.status(400).json({ error: 'Invalid complaint photograph URL. Please re-upload the image.' });
        return;
      }

      const nameValidation = validateReporterName(String(reporter_name || ''));
      if (!nameValidation.valid) {
        res.status(400).json({ error: nameValidation.error || 'Please enter your full name.' });
        return;
      }

      const mobileValidation = validateMobilePair(
        String(mobile_number || ''),
        String(confirm_mobile_number || '')
      );
      if (!mobileValidation.valid) {
        res.status(400).json({ error: mobileValidation.error });
        return;
      }

      const lat = Number(latitude);
      const lng = Number(longitude);
      if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
        res.status(400).json({ error: 'Valid GPS coordinates are required.' });
        return;
      }

      const trackingId = generateTrackingId();
      const created = await store.createReport({
        tracking_id: trackingId,
        title: title.trim(),
        description: description.trim(),
        category: category as CivicCategory,
        location: String(location || ward || 'Chennai').trim(),
        ward: String(ward || location || 'Chennai').trim(),
        address: address.trim(),
        latitude: Number(lat.toFixed(6)),
        longitude: Number(lng.toFixed(6)),
        before_photo_url: before_photo_url.trim(),
        reporter_name: nameValidation.normalized,
        mobile_number: mobileValidation.normalized,
      });

      res.status(201).json({ report: created });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || 'Failed to submit complaint.' });
    }
  });

  // Public community appreciation upvote
  app.post('/api/reports/:id/thank', async (req, res) => {
    try {
      const updated = await store.incrementThanks(req.params.id);
      if (!updated) {
        res.status(404).json({ error: 'Report not found.' });
        return;
      }
      res.json({ report: updated });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || 'Failed to thank team.' });
    }
  });

  // Public staff list (active names/wings for attribution)
  app.get('/api/staff', async (_req, res) => {
    try {
      const staff = await store.listStaff();
      res.json({
        gccAdmins: staff.gccAdmins.map(({ email: _e, phone: _p, ...rest }) => rest),
        workers: staff.workers.map(({ phone: _p, ...rest }) => rest),
      });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || 'Failed to load staff.' });
    }
  });

  // Authenticated Admin / GCC Admin: full reports list
  app.get(
    '/api/admin/reports',
    requireAuth(['admin', 'gcc_admin']),
    async (req: AuthenticatedRequest, res) => {
      try {
        const reports = await store.listReports(true);
        res.json({ reports, role: req.auth!.sub });
      } catch (err) {
        res.status(500).json({ error: (err as Error).message || 'Failed to load dashboard reports.' });
      }
    }
  );

  // Authenticated CSV export
  app.get(
    '/api/reports/export',
    requireAuth(['admin', 'gcc_admin']),
    async (req: AuthenticatedRequest, res) => {
      try {
        let reports = await store.listReports(true);
        const { gccAdminId, status } = req.query;
        if (typeof gccAdminId === 'string' && gccAdminId) {
          reports = reports.filter((r) => r.assigned_gcc_admin_id === gccAdminId);
        }
        if (typeof status === 'string' && status && status !== 'All') {
          reports = reports.filter((r) => r.status === status);
        }

        const csv = buildReportsCsv(reports, req.auth!.sub === 'admin');
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="cleanloop-reports-${new Date().toISOString().slice(0, 10)}.csv"`
        );
        res.send(csv);
      } catch (err) {
        res.status(500).json({ error: (err as Error).message || 'CSV export failed.' });
      }
    }
  );

  // Authenticated Admin / GCC Admin: update complaint status, assignments, repair proof
  // Registered on both PATCH /api/reports/:id and POST /api/reports/:id/update so strict HTTP proxies never block PATCH
  const handleOfficerReportUpdate = async (req: AuthenticatedRequest, res: Response) => {
    try {
      const role = req.auth!.sub;
      const existing = await store.getReportById(req.params.id, true);
      if (!existing) {
        res.status(404).json({ error: 'Complaint not found.' });
        return;
      }

      const {
        status,
        status_note,
        assigned_gcc_admin_id,
        assigned_worker_id,
        after_photo_url,
        repair_notes,
      } = req.body ?? {};

      const staff = await store.listStaff();
      const patch: Record<string, any> = {};
      let resolvedStatus: ReportStatus | undefined;

      if (typeof status === 'string' && status) {
        const nextStatus = status as ReportStatus;
        if (nextStatus !== existing.status && !canRoleSetStatus(role, nextStatus)) {
          res.status(403).json({
            error: `Role '${role}' cannot mark a complaint as '${status}'.`,
          });
          return;
        }
        resolvedStatus = nextStatus;
        patch.status = resolvedStatus;
        if (resolvedStatus === 'Resolved') {
          patch.resolved_at = existing.resolved_at || new Date().toISOString();
        }
        if (resolvedStatus === 'Verified') {
          patch.verified_by = req.auth!.displayName;
          patch.verified_at = existing.verified_at || new Date().toISOString();
          patch.resolved_at = existing.resolved_at || patch.resolved_at || new Date().toISOString();
        }
      }

      if (assigned_gcc_admin_id !== undefined) {
        if (role !== 'admin') {
          res.status(403).json({ error: 'Only Platform Admin can assign GCC Administrators.' });
          return;
        }
        if (assigned_gcc_admin_id) {
          const adminObj = staff.gccAdmins.find((a) => a.id === assigned_gcc_admin_id);
          if (!adminObj) {
            res.status(400).json({ error: 'Selected GCC Administrator not found.' });
            return;
          }
          patch.assigned_gcc_admin_id = adminObj.id;
          patch.assigned_gcc_admin_name = adminObj.name;
          if (!patch.status) {
            patch.status = 'Assigned';
            resolvedStatus = 'Assigned';
          }
        } else {
          patch.assigned_gcc_admin_id = null;
          patch.assigned_gcc_admin_name = null;
        }
      }

      if (assigned_worker_id !== undefined) {
        if (assigned_worker_id) {
          const workerObj = staff.workers.find((w) => w.id === assigned_worker_id);
          if (!workerObj) {
            res.status(400).json({ error: 'Selected field worker not found.' });
            return;
          }
          patch.assigned_worker_id = workerObj.id;
          patch.assigned_worker_name = workerObj.name;
          patch.assigned_worker_code = workerObj.code;
          patch.assigned_worker_wing = workerObj.wing;
          if (!patch.status && existing.status === 'Submitted') {
            patch.status = 'In Progress';
            resolvedStatus = 'In Progress';
          }
        } else {
          patch.assigned_worker_id = null;
          patch.assigned_worker_name = null;
          patch.assigned_worker_code = null;
          patch.assigned_worker_wing = null;
        }
      }

      if (typeof after_photo_url === 'string' && after_photo_url.trim()) {
        if (!isValidUploadedPhotoUrl(after_photo_url)) {
          res.status(400).json({ error: 'Invalid after-repair photograph URL.' });
          return;
        }
        patch.after_photo_url = after_photo_url.trim();
        if ((patch.status === 'Resolved' || existing.status === 'Resolved') && !patch.resolved_at && !existing.resolved_at) {
          patch.resolved_at = new Date().toISOString();
        }
      }

      if (typeof repair_notes === 'string') {
        patch.repair_notes = repair_notes.trim();
      }

      const timelineStatus = resolvedStatus || existing.status;
      const noteText =
        typeof status_note === 'string' && status_note.trim()
          ? status_note.trim()
          : resolvedStatus && resolvedStatus !== existing.status
            ? `Status updated to ${resolvedStatus} by ${req.auth!.displayName}.`
            : `Complaint details updated by ${req.auth!.displayName}.`;

      const updated = await store.updateReport(
        existing.id,
        patch,
        {
          status: timelineStatus,
          note: noteText,
          actor_name: req.auth!.displayName,
          actor_role: role,
        },
        true
      );

      if (!updated) {
        res.status(404).json({ error: 'Complaint not found.' });
        return;
      }

      res.json({ report: updated });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || 'Failed to update complaint.' });
    }
  };

  app.patch('/api/reports/:id', requireAuth(['admin', 'gcc_admin']), handleOfficerReportUpdate);
  app.post('/api/reports/:id/update', requireAuth(['admin', 'gcc_admin']), handleOfficerReportUpdate);

  // Admin-only staff management
  app.get('/api/admin/staff', requireAuth(['admin', 'gcc_admin']), async (_req, res) => {
    const staff = await store.listStaff();
    res.json(staff);
  });

  app.post('/api/admin/gcc-admins', requireAuth(['admin']), async (req, res) => {
    const { name, designation, zone, wards, email, phone } = req.body ?? {};
    if (typeof name !== 'string' || !name.trim() || typeof zone !== 'string' || !zone.trim()) {
      res.status(400).json({ error: 'Name and zone are required.' });
      return;
    }
    const created = await store.addGccAdmin({
      name: name.trim(),
      designation: String(designation || 'Zonal Officer').trim(),
      zone: zone.trim(),
      wards: Array.isArray(wards) ? wards : [],
      email: typeof email === 'string' ? email.trim() : undefined,
      phone: typeof phone === 'string' ? phone.trim() : undefined,
      active: true,
    });
    res.status(201).json({ gccAdmin: created });
  });

  app.patch('/api/admin/gcc-admins/:id', requireAuth(['admin']), async (req, res) => {
    const { active } = req.body ?? {};
    const updated = await store.toggleGccAdmin(req.params.id, Boolean(active));
    if (!updated) {
      res.status(404).json({ error: 'GCC Administrator not found.' });
      return;
    }
    res.json({ gccAdmin: updated });
  });

  app.post('/api/admin/workers', requireAuth(['admin', 'gcc_admin']), async (req, res) => {
    const { code, name, wing, zone, phone } = req.body ?? {};
    if (typeof code !== 'string' || !code.trim() || typeof name !== 'string' || !name.trim()) {
      res.status(400).json({ error: 'Worker code and name are required.' });
      return;
    }
    const created = await store.addWorker({
      code: code.trim().toUpperCase(),
      name: name.trim(),
      wing: String(wing || 'General Civic Engineering Wing').trim(),
      zone: String(zone || 'Zone IX - Teynampet').trim(),
      phone: typeof phone === 'string' ? phone.trim() : undefined,
      active: true,
    });
    res.status(201).json({ worker: created });
  });

  app.patch('/api/admin/workers/:id', requireAuth(['admin', 'gcc_admin']), async (req, res) => {
    const { active } = req.body ?? {};
    const updated = await store.toggleWorker(req.params.id, Boolean(active));
    if (!updated) {
      res.status(404).json({ error: 'Field worker not found.' });
      return;
    }
    res.json({ worker: updated });
  });

  // Return JSON 404 for unmatched API routes rather than SPA HTML
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Mount Vite in dev or serve built dist/ in production (never run Vite dev server in production)
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const rootDir = import.meta.dirname ?? process.cwd();
    const distDir = path.resolve(rootDir, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CleanLoop server listening on http://0.0.0.0:${PORT} (production=${isProduction})`);
  });
}

createApp().catch((err) => {
  console.error('Failed to start CleanLoop server:', err);
  process.exit(1);
});
