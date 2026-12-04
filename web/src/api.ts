export async function api(path:string, method='GET', body?:unknown) {
  const response = await fetch('/api/v1'+path,{method,headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
  if(!response.ok) {
    const message = await response.json().catch(()=>null);
    if (typeof message?.detail === 'string' && response.status !== 401 && response.status !== 403)
      throw new Error(message.detail);
    throw new Error(response.status===401?'Sign in required.':response.status===403?'You are not authorized for this action.':`Request failed (${response.status}).`);
  }
  return response.json();
}
