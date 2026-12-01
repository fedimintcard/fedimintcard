'use strict';

const test=require('node:test');
const assert=require('node:assert/strict');
const {EventEmitter}=require('node:events');
const {mkdtempSync,rmSync}=require('node:fs');
const {join}=require('node:path');
const {tmpdir}=require('node:os');
const {Delivery}=require('./matrix.cjs');
const {Outbox,checkKeyDelivery,identityFingerprint}=require('./transfer.cjs');
const {lock}=require('./server.cjs');

const room='!r:example', recipient='@holder:example',sender='@till:example';
const pins={[sender]:{device:'A',ed:'sa',curve:'sc'},[recipient]:{device:'B',ed:'ra',curve:'rc'}};
const binding={room_id:room,recipient_id:recipient,recipient_fingerprint:identityFingerprint(recipient,pins[recipient])};
const input={...binding,ecash:'fixture-only',federation_id:'a'.repeat(64),sender_operation_id:'b'.repeat(64),amount_msat:2000};

function setup(){
  const bot=new EventEmitter();
  bot.getRoomState=async()=>[
    ...[sender,recipient].map(user=>({type:'m.room.member',state_key:user,content:{membership:'join'}})),
    {type:'m.room.encryption',state_key:'',content:{algorithm:'m.megolm.v1.aes-sha2'}},
    {type:'m.room.join_rules',state_key:'',content:{join_rule:'invite'}}];
  const keys=Object.fromEntries(Object.entries(pins).map(([user,k])=>[user,{[k.device]:{
    user_id:user,device_id:k.device,keys:{['ed25519:'+k.device]:k.ed,['curve25519:'+k.device]:k.curve}}}]));
  const calls=[];
  bot.doRequest=async(method,url,params,content)=>{
    if(url.endsWith('/keys/query'))return {device_keys:keys};
    if(url.endsWith('/messages'))return {chunk:[]};
    calls.push([method,url,content]);
    if(calls.length===1)throw Error('simulated lost acknowledgement');
    return {event_id:'$delivery'};
  };
  bot.crypto={clientDeviceEd25519:'sa',encryptRoomEvent:async()=>({algorithm:'m.megolm.v1.aes-sha2',ciphertext:'opaque'})};
  bot.sendToDevices=async()=>{};
  const out=new Outbox(':memory:');
  const delivery=new Delivery(bot,sender,{room,recipient,pins},out);
  return {delivery,bot,keys,calls,out};
}

test('restart or lost acknowledgement uses one immutable ciphertext and transaction',async()=>{
  const {delivery,calls,out}=setup();
  await assert.rejects(delivery.deliver('p1',input),/lost acknowledgement/);
  await assert.rejects(delivery.deliver('p1',{...input,amount_msat:3000}),/transfer_changed/);
  assert.deepEqual(await delivery.deliver('p1',input),{state:'delivered'});
  assert.deepEqual(calls[0],calls[1]);
  assert.ok(!out.get('p1').envelope.includes(input.ecash));
  await assert.rejects(delivery.deliver('p2',input),/operation_already_assigned/);
});

test('only the enrolled device can confirm the exact redeemed transfer',async()=>{
  const {delivery,bot,out}=setup();
  await assert.rejects(delivery.deliver('p1',input));
  await delivery.deliver('p1',input);
  const event={event_id:'$receipt',type:'m.room.message',sender:recipient,content:{msgtype:'xyz.fedi.payment',status:'received',
    paymentId:out.get('p1').payment,senderOperationId:input.sender_operation_id,senderId:sender,recipientId:recipient,
    receiverOperationId:'c'.repeat(64),ecash:input.ecash,amount:input.amount_msat,federationId:input.federation_id}};
  const emit=(key,e)=>{bot.emit('room.encrypted_event',room,{event_id:e.event_id,content:{sender_key:key}});bot.emit('room.decrypted_event',room,e);};
  emit('other',event);
  emit('rc',{...event,content:{...event.content,amount:500}});
  assert.equal(out.get('p1').receipt,null);
  emit('rc',event);
  assert.equal((await delivery.deliver('p1',input)).state,'received');
});

test('device change or extra key recipient stops delivery before payment leaves',async()=>{
  const {delivery,keys,calls}=setup();
  keys[recipient].B.keys['ed25519:B']='changed';
  await assert.rejects(delivery.deliver('p',input),/paired_device_changed/);
  assert.equal(calls.length,0);
  assert.throws(()=>checkKeyDelivery('m.room.encrypted',{[recipient]:{C:{}}},pins),/unpaired_device/);
  assert.throws(()=>checkKeyDelivery('m.room.encrypted',{[recipient]:{B:{algorithm:'m.olm.v1.curve25519-aes-sha2',ciphertext:{wrong:{}}}}},pins));
});

test('durable reservation survives a reopened database and refuses a competing process',()=>{
  const dir=mkdtempSync(join(tmpdir(),'fedi-outbox-'));
  try {
    const lease=lock(dir);
    assert.throws(()=>lock(dir));
    const file=join(dir,'state.db'),a=new Outbox(file);
    const first=a.reserve('p','digest',input);
    a.db.close();
    const b=new Outbox(file);
    assert.equal(b.reserve('p','digest',input).payment,first.payment);
    b.db.close();
    lease.close();
  } finally {rmSync(dir,{recursive:true,force:true});}
});

test('restarting with a different local sender key cannot replace the registered pilot device', () => {
  const {guardDeviceUploads} = require('./matrix.cjs');
  const calls = [];
  const client = {doRequest(...args) { calls.push(args); }};
  const sender = '@till:example.org';
  const pin = {device: 'SENDER', ed: 'original-signing-key', curve: 'original-encryption-key'};
  guardDeviceUploads(client, sender, pin);
  const route = '/_matrix/client/v3/keys/upload';
  const keys = {'ed25519:SENDER': pin.ed, 'curve25519:SENDER': pin.curve};
  const device = {user_id: sender, device_id: pin.device, keys};
  assert.throws(() => client.doRequest('POST', route, null,
    {device_keys: {...device, keys: {...keys, 'ed25519:SENDER': 'unexpected-key'}}}), /sender_keys_changed/);
  assert.equal(calls.length, 0);
  client.doRequest('POST', route, null, {device_keys: device});
  client.doRequest('POST', route, null, {one_time_keys: {}});
  assert.equal(calls.length, 2);
});
