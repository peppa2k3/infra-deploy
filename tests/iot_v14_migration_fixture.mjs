/* Local-only real-stack verification across host transaction boundaries. */
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {randomUUID,X509Certificate} from 'node:crypto';
import {lookup} from 'node:dns/promises';
import {setTimeout as sleep} from 'node:timers/promises';
const [phase,fixture,appRoot]=process.argv.slice(2);
assert.ok(['baseline','rollback','managed'].includes(phase));
assert.equal(process.env.GITHUB_ACTIONS,'true');
const {address}=await lookup('iot.techreview.io.vn',{family:4});
assert.equal(address,'127.0.0.1','never contact the real VPS');
const require=createRequire(appRoot+'/backend/package.json');
const mqtt=require('mqtt');
const vars=JSON.parse(readFileSync(fixture+'/creds.json'));
const root='https://iot.techreview.io.vn';
const id='legacy-ci-01';
const ca=readFileSync(fixture+'/mqtt-ca.crt');
const auth=async()=>{
  const res=await fetch(root+'/api/auth/login',{method:'POST',headers:{origin:root,'content-type':'application/json'},body:JSON.stringify({username:'iot-admin',password:vars.admin}),signal:AbortSignal.timeout(20000)});
  assert.equal(res.status,200,'existing owner password works');
  return res.headers.get('set-cookie').split(';')[0];
};
const cookie=await auth();
async function request(path,{method='GET',body,session=cookie,expected=200}={}){
  const res=await fetch(root+path,{method,headers:{cookie:session,...(method==='GET'?{}:{origin:root,'content-type':'application/json'})},...(method==='GET'?{}:{body:JSON.stringify(body??{})}),signal:AbortSignal.timeout(65000)});
  assert.equal(res.status,expected,`${method} ${path} HTTP status`);
  return res;
}
async function wait(fn,label,timeout=35000){const end=Date.now()+timeout;for(;;){if(await fn())return;if(Date.now()>end)throw Error('Timeout '+label);await sleep(250);}}
async function connect(username,password){
  return mqtt.connectAsync('mqtts://127.0.0.1:8883',{username,password,ca,servername:'iot.techreview.io.vn',rejectUnauthorized:true,clean:true,reconnectPeriod:0,connectTimeout:5000,protocolVersion:4});
}
const topic=`iot/${id}`;
const peer=await connect(id,vars.device);
const bootId=randomUUID();
try{
  await peer.publishAsync(topic+'/status',JSON.stringify({online:true,protocolVersion:2,bootId,sensorState:'ok'}),{qos:1,retain:true});
  await peer.publishAsync(topic+'/telemetry',JSON.stringify({protocolVersion:2,bootId,sensorState:'ok',temperature:25,humidity:53,rssi:-48,led:false}),{qos:1});
  await wait(async()=> (await(await request('/api/devices')).json()).some(d=>d._id===id&&d.online),'legacy MQTT credential reported');
  const history=async()=>await(await request('/api/devices/'+id+'/telemetry?limit=50')).json();
  await wait(async()=> (await history()).length>0,'persisted legacy telemetry');
  if(phase==='baseline'){
    const h=await history();
    await request('/api/devices/'+id,{method:'PATCH',body:{name:'Migration sentinel',room:'CI fixture'}});
    writeFileSync(fixture+'/before.json',JSON.stringify({row:h[0]._id,cookie}),{mode:0o600});
  }else{
    const prior=JSON.parse(readFileSync(fixture+'/before.json'));
    assert.ok((await history()).some(row=>row._id===prior.row),'prior Mongo telemetry survived transaction');
    assert.equal((await(await request('/api/devices')).json()).find(d=>d._id===id).name,'Migration sentinel');
    await request('/api/auth/me',{session:prior.cookie});
  }
  const health=await(await request('/api/health')).json();
  assert.equal(health.mongo,true);assert.equal(health.mqtt,true);
  if(phase==='managed'){
    assert.equal(health.credentials,true);
    const inventory=await(await request('/api/owner/devices')).json();
    assert.ok(inventory.managementAvailable);
    assert.equal(inventory.devices.find(d=>d.deviceId===id).enrollment,'active');
    const download=Buffer.from(await(await request('/api/owner/ca')).text());
    assert.ok(download.equals(ca),'public MQTT CA exactly preserved');
    const details=await(await request('/api/owner/onboarding')).json();
    assert.equal(details.caFingerprint,new X509Certificate(ca).fingerprint256);
  } else assert.equal(health.credentials,undefined);
} finally{await peer.endAsync(true);}
if(phase==='managed'){
  const webRequire=createRequire(appRoot+'/web/package.json');
  const {chromium}=webRequire('@playwright/test');
  const browser=await chromium.launch({headless:true,...(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{})});
  try{
    const context=await browser.newContext({ignoreHTTPSErrors:true}); // only pinned disposable HTTPS loopback
    const page=await context.newPage();
    await page.goto(root);
    await page.getByPlaceholder('Tài khoản',{exact:true}).fill('iot-admin');
    await page.getByPlaceholder('Mật khẩu',{exact:true}).fill(vars.admin);
    await page.getByRole('button',{name:'Đăng nhập',exact:true}).click();
    await page.getByRole('heading',{name:'Trạm điều khiển IoT'}).waitFor({timeout:45000});
    assert.ok((await context.cookies()).some(c=>c.name==='token'&&c.secure&&c.httpOnly&&c.sameSite==='Strict'));
    await page.getByRole('button',{name:'Quản lý thiết bị',exact:true}).click();
    const form=page.getByRole('form',{name:'Đăng ký thiết bị'});
    const newId='migration-ci-02';
    await form.getByLabel('Mã thiết bị',{exact:true}).fill(newId);
    await form.getByLabel('Tên hiển thị',{exact:true}).fill('CI new enrollment');
    const pending=page.waitForResponse(r=>r.url()===root+'/api/owner/devices'&&r.request().method()==='POST',{timeout:65000});
    await form.getByRole('button',{name:'Đăng ký',exact:true}).click();
    const response=await pending; assert.equal(response.status(),201);
    const enrolled=(await response.json()).credentials;
    assert.equal(enrolled.username,newId);
    const secret=page.getByLabel('Mật khẩu MQTT (chỉ hiển thị một lần)',{exact:true});
    assert.ok((await secret.inputValue())===enrolled.password,'one-time browser credential');
    const device=await connect(enrolled.username,enrolled.password);
    await device.endAsync(true);
    await page.getByRole('button',{name:'Đã lưu an toàn',exact:true}).click();
    await secret.waitFor({state:'detached'});
    await page.getByRole('button',{name:'Đăng xuất',exact:true}).click();
    await page.getByRole('heading',{name:'Đăng nhập'}).waitFor({timeout:30000});
    await context.close();
  } finally{await browser.close();}
}
console.log('PASS migration fixture '+phase+': preexisting owner, device TLS/hash and persisted telemetry'+(phase==='managed'?'; new owner browser provisioning':''));
