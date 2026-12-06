import { createClient } from 'npm:@supabase/supabase-js@2.49.1';

const url = Deno.env.get('SUPABASE_URL')!;
const anonKey = Deno.env.get('SUPABASE_ANON_KEY')!;
const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
const admin = createClient(url, serviceKey, { auth: { persistSession: false } });
const allowedOrigin = 'https://terrace-pingpong.netlify.app';

Deno.serve(async (request: Request) => {
  const headers = {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': allowedOrigin,
    'Access-Control-Allow-Headers': 'authorization, apikey, content-type, x-client-info',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
  };
  const reply = (status: number, body: object) => new Response(JSON.stringify(body), { status, headers });
  if (request.headers.get('Origin') !== allowedOrigin) return reply(403, { error: '허용되지 않은 요청입니다.' });
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
  if (request.method !== 'POST') return reply(405, { error: '허용되지 않은 요청입니다.' });

  try {
    const token = request.headers.get('Authorization')?.match(/^Bearer (.+)$/)?.[1];
    if (!token) return reply(401, { error: '로그인이 필요합니다.' });
    const caller = createClient(url, anonKey, {
      auth: { persistSession: false },
      global: { headers: { Authorization: `Bearer ${token}` } },
    });
    const { data: identity, error: identityError } = await caller.auth.getUser(token);
    if (identityError || !identity.user) return reply(401, { error: '다시 로그인해 주세요.' });

    const { data: board, error: boardError } = await caller.rpc('rally_board');
    if (boardError || board?.admin !== true) return reply(403, { error: '관리자 권한이 필요합니다.' });

    const body = await request.json();
    const memberId = body?.member_id;
    if (typeof memberId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f-]{27,28}$/i.test(memberId))
      return reply(400, { error: '회원 정보를 확인해 주세요.' });
    const member = board.members?.find((entry: { id: string; status: string }) =>
      entry.id === memberId && entry.status === '승인');
    if (!member) return reply(403, { error: '승인된 일반 회원만 재설정할 수 있습니다.' });

    const { data: target, error: targetError } = await admin.auth.admin.getUserById(memberId);
    if (targetError || target.user?.email?.match(/^[0-9]{8}@members\.terrace\.invalid$/) == null)
      return reply(404, { error: '회원 계정을 찾을 수 없습니다.' });

    const random = crypto.getRandomValues(new Uint8Array(18));
    const temporaryPassword = btoa(String.fromCharCode(...random))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const { error: updateError } = await admin.auth.admin.updateUserById(memberId, {
      password: temporaryPassword,
    });
    if (updateError) throw updateError;
    return reply(200, { temporary_password: temporaryPassword });
  } catch (error) {
    console.error('Password reset failed', error);
    return reply(500, { error: '임시 비밀번호 발급에 실패했습니다.' });
  }
});
