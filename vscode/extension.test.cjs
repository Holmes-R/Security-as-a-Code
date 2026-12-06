const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
function setup(trusted){
 const commands={},calls=[],warnings=[],diagnostics=[];
 const document={fileName:'/tmp/appsec.yaml',isDirty:false,uri:'policy',lineCount:1,lineAt:()=>({text:'version: 3'}),getText:()=> 'version: 3'};
 const vscode={workspace:{isTrusted:trusted,getConfiguration:()=>({inspect:()=>({globalValue:'/trusted/appsec',workspaceValue:'/untrusted/evil'})}),onDidSaveTextDocument:()=>({dispose(){}})},
  window:{activeTextEditor:{document},showWarningMessage:m=>warnings.push(m),showErrorMessage:m=>warnings.push(m)},
  languages:{createDiagnosticCollection:()=>({delete:uri=>diagnostics.push(uri),set(){}})},commands:{registerCommand:(name,fn)=>{commands[name]=fn;return {dispose(){}}}}};
 const context={module:{exports:{}},require:name=>name==='vscode'?vscode:name==='node:child_process'?{execFile:(...args)=>{calls.push(args);args[3](null,'{}','')}}:require(name)};
 vm.runInNewContext(fs.readFileSync(path.join(__dirname,'extension.cjs'),'utf8'),context);
 context.module.exports.activate({subscriptions:[]});
 return {commands,calls,warnings,diagnostics};
}
test('untrusted workspace never starts CLI',()=>{const s=setup(false);s.commands['appsec.validate']();assert.equal(s.calls.length,0);assert.equal(s.warnings.length,1)});
test('validation uses trusted executable, argument vector and bounded execution',()=>{
 const s=setup(true);s.commands['appsec.validate']();
 assert.equal(s.calls[0][0],'/trusted/appsec');assert.deepEqual(Array.from(s.calls[0][1]),['policy','validate','/tmp/appsec.yaml']);
 assert.equal(s.calls[0][2].shell,false);assert.equal(s.calls[0][2].timeout,20000);assert.equal(s.diagnostics[0],'policy');
});
test('manifest exposes all five local commands and schema association',()=>{
 const p=require('./package.json');assert.equal(p.contributes.commands.length,5);assert.ok(p.contributes.yamlValidation[0].fileMatch.includes('appsec.yaml'));
 assert.ok(JSON.parse(fs.readFileSync(path.join(__dirname,'policy.schema.json'),'utf8')).oneOf.length===3);
});
