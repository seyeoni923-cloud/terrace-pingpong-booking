-- 새 프로젝트 또는 이전 12월 버전의 SQL Editor에서 실행합니다.
begin;
create schema if not exists rally;
revoke all on schema rally from public, anon, authenticated;
create table if not exists rally.admins (member uuid primary key references auth.users on delete cascade);
-- 구형 12월 시간표의 회원과 예약을 그대로 보존합니다.
create table if not exists rally.settings (month date primary key, opens timestamptz not null);
create table if not exists rally.slots (
  starts timestamptz primary key, member uuid references auth.users on delete set null, nickname text
);
do $$ begin
  if exists (select from information_schema.columns where table_schema='rally' and table_name='settings' and column_name='id') then
    alter table rally.settings add column month date;
    update rally.settings set month=date '2026-12-01';
    alter table rally.settings drop column id;
    alter table rally.settings add primary key(month);
  end if;
end $$;
alter table rally.slots add column if not exists month date references rally.settings(month);
update rally.slots set month=date_trunc('month',starts at time zone 'Asia/Seoul')::date where month is null;
alter table rally.slots alter column month set not null;
create unique index if not exists slots_month_member on rally.slots(month,member);
alter table rally.slots drop constraint if exists slots_member_key;
drop function if exists public.rally_setup(date,time,time);
drop function if exists public.rally_board();
create or replace function public.rally_setup(lesson_month date, open_day date)
returns void language plpgsql security definer set search_path='' as $$
declare last_day date;
begin
  if not exists(select 1 from rally.admins where member=auth.uid()) then
    raise exception '관리자 권한이 필요합니다.';
  end if;
  if open_day is null then raise exception '접수 개시일을 입력해 주세요.'; end if;
  if lesson_month is null or extract(day from lesson_month)<>1 then raise exception '레슨 월을 확인해 주세요.'; end if;
  select max(d::date) into last_day from generate_series(lesson_month::timestamp,
    lesson_month+interval '1 month'-interval '1 day',interval '1 day') d where extract(isodow from d) in (2,4);
  if open_day>last_day then raise exception '접수일이 마지막 레슨일보다 늦습니다.'; end if;
  insert into rally.settings(month,opens) values (lesson_month,(open_day+time '11:00') at time zone 'Asia/Seoul');
  insert into rally.slots(month,starts) select lesson_month,t at time zone 'Asia/Seoul'
  from generate_series(last_day+time '18:20',last_day+time '20:50',interval '10 minutes') t;
exception when unique_violation then raise exception '이미 일정이 등록되었습니다.';
end $$;

-- 승인 명단은 관리자 함수만 수정할 수 있습니다.
create table if not exists rally.approved_members (
  member uuid primary key references auth.users on delete cascade,
  name text not null
);
create or replace function rally.has_access() returns boolean
language sql stable security definer set search_path='' as $$
  select exists(select 1 from rally.approved_members where member=auth.uid())
      or exists(select 1 from rally.admins where member=auth.uid())
$$;
-- 승인 화면에는 동호회 전용 로그인 아이디만 표시합니다.
create or replace view rally.membership_requests as
  select id, trim(raw_user_meta_data->>'name') as name,
    '8210' || left(email,8) as phone, created_at,
    case when raw_user_meta_data->>'dong' ~ '^[0-9]{1,4}동$'
      then raw_user_meta_data->>'dong' end as dong,
    case when raw_user_meta_data->>'ho' ~ '^[0-9]{1,4}호$'
      then raw_user_meta_data->>'ho' end as ho
  from auth.users
  where email ~ '^[0-9]{8}@members[.]terrace[.]invalid$'
    and email_confirmed_at is not null
    and length(trim(raw_user_meta_data->>'name')) between 1 and 30;
revoke all on rally.membership_requests from public, anon, authenticated;
create or replace function public.rally_approve(candidate uuid, expected_name text, expected_phone text)
returns void language plpgsql security definer set search_path='' as $$
begin
  if not exists(select 1 from rally.admins where member=auth.uid()) then
    raise exception '관리자 권한이 필요합니다.';
  end if;
  insert into rally.approved_members(member,name)
    select id,name from rally.membership_requests
    where id=candidate and phone=expected_phone and name=expected_name
    on conflict(member) do nothing;
  if not found then raise exception '신청 정보가 변경되었거나 이미 승인되었습니다. 새로고침해 주세요.'; end if;
end $$;
revoke all on function public.rally_approve(uuid,text,text) from public,anon;
grant execute on function public.rally_approve(uuid,text,text) to authenticated;
create or replace function public.rally_remove_member(target_member uuid)
returns void language plpgsql security definer set search_path='' as $$
declare actor uuid := auth.uid();
begin
  if actor is null or target_member is null then raise exception '로그인이 필요합니다.'; end if;
  if actor <> target_member and not exists(select 1 from rally.admins where member=actor) then
    raise exception '관리자 권한이 필요합니다.';
  end if;
  perform id from auth.users where id=target_member
    and email ~ '^[0-9]{8}@members[.]terrace[.]invalid$' for update;
  if not found then raise exception '등록된 동호회 계정을 찾을 수 없습니다.'; end if;
  if exists(select 1 from rally.admins where member=target_member) then
    raise exception '관리자 계정은 먼저 관리자 권한을 해제해야 합니다.';
  end if;
  if actor <> target_member and not exists(select 1 from rally.approved_members where member=target_member) then
    raise exception '승인된 회원만 강퇴할 수 있습니다.';
  end if;
  update rally.slots set member=null,nickname=null where member=target_member;
  delete from auth.users where id=target_member;
end $$;
revoke all on function public.rally_remove_member(uuid) from public, anon;
grant execute on function public.rally_remove_member(uuid) to authenticated;
create or replace function public.rally_board(request_month date default null) returns jsonb language sql security definer set search_path='' as $$
  with choice as (
    select month from rally.settings order by (month=request_month) desc nulls last,
      (month>=date_trunc('month',now() at time zone 'Asia/Seoul')::date) desc,
      case when month>=date_trunc('month',now() at time zone 'Asia/Seoul')::date then month end asc, month desc limit 1
  )
  select case when not exists(select 1 from auth.users where id=auth.uid()) then jsonb_build_object('removed',true)
  when not rally.has_access() then jsonb_build_object('pending',true)
  else jsonb_build_object('members',case when a.ok then (select coalesce(jsonb_agg(jsonb_build_object(
    'id',u.id,'name',u.name,'suffix',right(u.phone,4),'dong',u.dong,'ho',u.ho,
    'status',case when d.member is not null then '관리자'
      when m.member is not null then '승인' else '승인 대기' end) order by u.created_at),'[]'::jsonb)
    from rally.membership_requests u
    left join rally.approved_members m on m.member=u.id
    left join rally.admins d on d.member=u.id) end,
    'applicants',case when a.ok then (select coalesce(jsonb_agg(jsonb_build_object(
    'id',u.id,'name',u.name,'phone',u.phone,'dong',u.dong,'ho',u.ho) order by u.created_at),'[]'::jsonb)
    from rally.membership_requests u where not exists(select 1 from rally.approved_members m where m.member=u.id)
    and not exists(select 1 from rally.admins d where d.member=u.id)) end,'months',coalesce((select jsonb_agg(month order by month) from rally.settings),'[]'::jsonb),
    'month',(select month from choice),'now', clock_timestamp(), 'opens',(select opens from rally.settings join choice using(month)),
    'admin',a.ok,'slots',coalesce((select jsonb_agg(jsonb_build_object(
    'starts',starts,'taken',member is not null,'mine',coalesce(member=auth.uid(),false),
    'name',case when member is not null then nickname end) order by starts) from rally.slots join choice using(month)),'[]'::jsonb))
  end from (select exists(select 1 from rally.admins where member=auth.uid()) ok) a
$$;
create or replace function public.rally_book(slot_time timestamptz, cancel_booking boolean)
returns void language plpgsql security definer set search_path='' as $$
declare who uuid:=auth.uid(); holder uuid; label text;
begin
  if who is null then raise exception '로그인이 필요합니다.'; end if;
  perform id from auth.users where id=who for key share;
  if not rally.has_access() then raise exception '관리자 승인 후 예약할 수 있습니다.'; end if;
  select member into holder from rally.slots where starts=slot_time for update;
  if not found then raise exception '시간표를 다시 확인해 주세요.'; end if;
  if not exists(select 1 from rally.settings where month=date_trunc('month',slot_time at time zone 'Asia/Seoul')::date and opens<=clock_timestamp()) then
    raise exception '아직 예약 시작 전입니다.'; end if;
  if slot_time<=clock_timestamp() then raise exception '이 시간대의 월간 레슨 접수가 종료되었습니다.'; end if;
  if cancel_booking then
    if holder is distinct from who then raise exception '본인 예약만 취소할 수 있습니다.'; end if;
    update rally.slots set member=null,nickname=null where starts=slot_time;
  else
    if holder=who then return; end if;
    if holder is not null then raise exception '방금 마감된 시간입니다. 다른 시간을 선택해 주세요.'; end if;
    select coalesce((select name from rally.approved_members where member=who),
      left(trim(regexp_replace(raw_user_meta_data->>'name','[[:cntrl:]]',' ','g')),30))
    into label from auth.users where id=who;
    if coalesce(label,'')='' then raise exception '회원 이름을 확인해 주세요.'; end if;
    update rally.slots set member=who,nickname=label where starts=slot_time;
  end if;
exception when unique_violation then
  raise exception '회원당 한 타임만 예약할 수 있습니다. 기존 예약을 먼저 취소해 주세요.';
end $$;
revoke all on function public.rally_board(date),public.rally_book(timestamptz,boolean),public.rally_setup(date,date) from public,anon;
grant execute on function public.rally_board(date),public.rally_book(timestamptz,boolean),public.rally_setup(date,date) to authenticated;
commit;
