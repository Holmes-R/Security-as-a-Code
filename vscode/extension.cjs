const vscode=require('vscode');
const {execFile}=require('node:child_process');
const path=require('node:path');
function cli(args,callback){
 if(!vscode.workspace.isTrusted){vscode.window.showWarningMessage('Trust this workspace before invoking the local AppSec CLI.');return}
 const configured=vscode.workspace.getConfiguration('appsec').inspect('executable');
 const executable=configured?.globalValue||'appsec';
 execFile(executable,args,{timeout:20000,maxBuffer:256*1024,shell:false},(error,stdout,stderr)=>callback(error,stdout,stderr));
}
function active(){return vscode.window.activeTextEditor?.document}
async function display(value){const doc=await vscode.workspace.openTextDocument({content:typeof value==='string'?value:JSON.stringify(value,null,2),language:'json'});await vscode.window.showTextDocument(doc)}
function activate(context){
 const diagnostics=vscode.languages.createDiagnosticCollection('appsec');
 function validate(document=active()){
  if(!document||!/^appsec\.ya?ml$/.test(path.basename(document.fileName)))return;
  if(document.isDirty){vscode.window.showWarningMessage('Save the policy before CLI validation.');return}
  const args=['policy','validate',document.fileName];
  if(!/^version:\s*3\s*$/m.test(document.getText()))args.push('--migrate');
  cli(args,(error,_stdout,stderr)=>{
   if(!error){diagnostics.delete(document.uri);return}
   let detail={message:'Policy validation unavailable or failed. Check the CLI installation and policy.',line:1,column:1};
   try{const parsed=JSON.parse(stderr);if(parsed.error?.message)detail=parsed.error}catch{}
   const line=Math.max(0,Math.min((detail.line||1)-1,document.lineCount-1));
   const col=Math.max(0,Math.min((detail.column||1)-1,document.lineAt(line).text.length));
   diagnostics.set(document.uri,[new vscode.Diagnostic(new vscode.Range(line,col,line,col),detail.message,vscode.DiagnosticSeverity.Error)]);
  });
 }
 function run(args){cli(args,(error,stdout)=>{if(error)vscode.window.showErrorMessage('AppSec command failed or timed out. Inspect validated inputs and installed tooling.');else display(stdout)})}
 const commands={
  'appsec.validate':()=>validate(),
  'appsec.preview':async()=>{
   const doc=active();if(!doc||doc.isDirty){vscode.window.showWarningMessage('Open and save the application policy first.');return}
   const selected=await vscode.window.showOpenDialog({canSelectMany:true,openLabel:'Select trusted parent policies'});
   if(!selected?.length)return;
   const application=await vscode.window.showInputBox({prompt:'Application selector',value:'example'});if(!application)return;
   const environment=await vscode.window.showInputBox({prompt:'Environment selector',value:'production'});if(!environment)return;
   const team=await vscode.window.showInputBox({prompt:'Team selector',value:'default'});if(!team)return;
   const unit=await vscode.window.showInputBox({prompt:'Business unit selector',value:'default'});if(!unit)return;
   const files=[...new Set([...selected.map(x=>x.fsPath),doc.fileName])];
   run(['policy','resolve',...files.flatMap(f=>['--policy',f]),'--application',application,'--environment',environment,'--team',team,'--business-unit',unit]);
  },
  'appsec.diff':async()=>{const files=await vscode.window.showOpenDialog({canSelectMany:true,openLabel:'Select exactly two policy versions'});if(files?.length!==2){vscode.window.showWarningMessage('Choose two saved policy files.');return}run(['policy','diff',files[0].fsPath,files[1].fsPath])},
  'appsec.results':async()=>{const files=await vscode.window.showOpenDialog({canSelectMany:false,filters:{'Saved evaluation':['json']}});if(files?.[0])await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(files[0]))},
  'appsec.documentation':async()=>vscode.window.showTextDocument(await vscode.workspace.openTextDocument(vscode.Uri.joinPath(context.extensionUri,'POLICY.md')))
 };
 context.subscriptions.push(diagnostics,vscode.workspace.onDidSaveTextDocument(validate),...Object.entries(commands).map(([name,action])=>vscode.commands.registerCommand(name,action)));
}
module.exports={activate,cli};
