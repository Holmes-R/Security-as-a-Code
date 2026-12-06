export async function api(path:string, method='GET', body?:unknown, headers?:Record<string,string>) {
  const response = await fetch('/api/v1'+path,{method,headers:{'Content-Type':'application/json',...(headers||{})},body:body===undefined?undefined:JSON.stringify(body)});
  if(!response.ok) {
    const message = await response.json().catch(()=>null);
    if (typeof message?.detail === 'string' && response.status !== 401 && response.status !== 403)
      throw new Error(message.detail);
    throw new Error(response.status===401?'Sign in required.':response.status===403?'You are not authorized for this action.':`Request failed (${response.status}).`);
  }
  return response.json();
}
export function idempotencyKey(){return (globalThis.crypto?.randomUUID?.() ?? `key-${Date.now()}-${Math.random().toString(16).slice(2)}`)}
