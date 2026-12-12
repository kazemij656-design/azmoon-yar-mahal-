
import {hashPassword, verifyPassword, randomToken, json, getSession} from "./security.js";

const sessions = new Map();
const fail = (message, status=400) => json({ok:false,error:message}, status);

async function body(req) {
  try { return await req.json(); } catch { return {}; }
}

function cookie(token, maxAge=60*60*12) {
  return `session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

async function requireAdmin(req) {
  const token = getSession(req);
  return token && sessions.has(token) ? sessions.get(token) : null;
}

async function api(req, env, url) {
  const path = url.pathname;

  if (req.method==="POST" && path==="/api/setup") {
    if (!env.ADMIN_SETUP_KEY || req.headers.get("x-setup-key") !== env.ADMIN_SETUP_KEY)
      return fail("کلید راه‌اندازی معتبر نیست.", 403);

    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
    if (count.n) return fail("حساب مدیر قبلاً ساخته شده است.", 409);

    const b = await body(req);
    if (!b.username || !b.password || String(b.password).length<12)
      return fail("نام کاربری و رمز حداقل ۱۲ کاراکتری لازم است.");

    const hashed = await hashPassword(String(b.password));
    await env.DB.prepare("INSERT INTO admins(username,password_hash) VALUES(?,?)")
      .bind(String(b.username),hashed).run();

    return json({ok:true,message:"حساب مدیر ساخته شد."});
  }

  if (req.method==="POST" && path==="/api/login") {
    const b = await body(req);
    const admin = await env.DB.prepare("SELECT * FROM admins WHERE username=?")
      .bind(String(b.username||"")).first();

    if (!admin || !(await verifyPassword(String(b.password||""),admin.password_hash)))
      return fail("نام کاربری یا رمز نادرست است.",401);

    const token = randomToken();
    sessions.set(token,{id:admin.id,username:admin.username});
    return json({ok:true,username:admin.username},200,{"set-cookie":cookie(token)});
  }

  if (req.method==="POST" && path==="/api/logout") {
    const token = getSession(req);
    if(token) sessions.delete(token);
    return json({ok:true},200,{"set-cookie":cookie("",0)});
  }

  if (path.startsWith("/api/admin/")) {
    const admin = await requireAdmin(req);
    if(!admin) return fail("ابتدا وارد پنل مدیریت شوید.",401);

    if(req.method==="GET" && path==="/api/admin/members") {
      const {results} = await env.DB.prepare(
        "SELECT id,member_code,full_name,father_name,youth_mobile,father_mobile,grade,active,created_at FROM members ORDER BY id DESC"
      ).all();
      return json({ok:true,results});
    }

    if(req.method==="POST" && path==="/api/admin/members") {
      const b = await body(req);
      if(!b.full_name || !b.father_name)
        return fail("نام نوجوان و نام پدر الزامی است.");

      const code = "JIL-"+crypto.randomUUID().replaceAll("-","").slice(0,8).toUpperCase();

      await env.DB.prepare(
        "INSERT INTO members(member_code,full_name,father_name,youth_mobile,father_mobile,grade) VALUES(?,?,?,?,?,?)"
      ).bind(code,b.full_name,b.father_name,b.youth_mobile||"",b.father_mobile||"",b.grade||"").run();

      return json({ok:true,member_code:code});
    }

    if(req.method==="GET" && path==="/api/admin/exams") {
      const {results} = await env.DB.prepare("SELECT * FROM exams ORDER BY id DESC").all();
      return json({ok:true,results});
    }

    if(req.method==="POST" && path==="/api/admin/exams") {
      const b = await body(req);
      if(!b.title) return fail("عنوان آزمون الزامی است.");

      const result = await env.DB.prepare(
        "INSERT INTO exams(title,description,duration_minutes,status) VALUES(?,?,?,'draft')"
      ).bind(b.title,b.description||"",Math.max(1,Number(b.duration_minutes)||20)).run();

      return json({ok:true,id:result.meta.last_row_id});
    }

    if(req.method==="GET" && path==="/api/admin/summary") {
      const members = await env.DB.prepare("SELECT COUNT(*) n FROM members WHERE active=1").first();
      const exams = await env.DB.prepare("SELECT COUNT(*) n FROM exams").first();
      const attempts = await env.DB.prepare("SELECT COUNT(*) n FROM attempts").first();

      return json({ok:true,members:members.n,exams:exams.n,attempts:attempts.n});
    }
  }

  if(req.method==="GET" && path==="/api/health")
    return json({ok:true,service:"azmoon-yar-mahal",version:"0.1.0"});

  return fail("مسیر پیدا نشد.",404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if(url.pathname.startsWith("/api/")) {
      try { return await api(request,env,url); }
      catch(e) {
        return fail("خطای داخلی سرور. تنظیمات پایگاه داده را بررسی کنید.",500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
