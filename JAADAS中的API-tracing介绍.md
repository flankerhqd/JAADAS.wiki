JAADAS中的API tracing介绍
#API tracing

JAADAS中提供了两种API tracing的方法,分别是intra-procedural 和 inter-procedural.两种方法各有千秋, 当使用者希望快速得到结果而可以容忍精度牺牲时,可采用intra-procedural的办法.如果希望以少部分扫描时间换取精度提升,那么可以适用inter-procedural.

这两种方法分别基于FlowAnalysis和IFDS框架. 从简到难,我们先介绍Intra-procedural.

##Intra-procedural

Intra-procedural,顾名思意, 是只考虑函数内的数据流动来进行判断的方法, 最容易实现也速度最快,适合作一些需要实时响应的界面或者工具,例如IDE, web在线代码分析平台等.

依托于Soot强大而丰富的API, 使用soot实现过程内分析仅仅需要几句话, 我们下面以JAADAS中提供的CheckSignatureFakeID.scala插件为例, 代码见jade/src/main/scala/org.k33nteam.jade/propagation/methodplugins/CheckSignatureFakeID.scala

##CheckSignatureFakeID插件检测目的

在2014年,FakeID漏洞引发了业界诸多关注,堪称当年严重Android安全漏洞之一. 该漏洞的细节在这里就不赘述了,简单来说, 在校验证书的时候, 证书有可能是返回一个数组. 在早版本的Android中,这个证书数组并不是被系统强制链校验 
的, 也就是说攻击者可以将一个公开的App签名证书(例如Adobe, Huawei)加入自己的签名链中, 但签名的证书还是攻击者自己的.

而很多应用在校验证书的时候, 选择也相信校验链上的非第一个证书, 就有可能事实上校验到了一个攻击者放置的假证书, 从而认为这是一个由可信机构(证书)签名过的应用.

这个插件就是为了检测这种不安全的开发规范. 检测点选取在了对signature array的访问检测上. 通过过程内后向数据流分析, 确定对signature array的访问idx是不是不为0的整数(array[0]恒定为开发者自己的整数), 如果是, 则代表开发者没有对证书链作完整校验,可能会被fakeid漏洞所影响.

##代码分析

###提取出目前加载的所有函数并应用检测逻辑

	override def getResult(scene: Scene): Iterable[VulnResult] = {
	  (for(sc <- scene.getApplicationClasses; sm <- sc.getMethods; if sm.hasActiveBody) yield checkSignatureFakeID(sm.getActiveBody)).flatten
	}
###提取出所有进行数组索引访问的语句.

	val ret = ListBuffer[VulnResult]()
	    val idxs = ListBuffer[(Stmt, Value)]()
	    for (unit <- body.getUnits) {

	      val stmt: Stmt = unit.asInstanceOf[Stmt]
	      if (stmt.containsArrayRef) {
	        val ref: JArrayRef = stmt.getArrayRef.asInstanceOf[JArrayRef]
	        val base: Value = ref.getBase
	        val arrayType: ArrayType = base.getType.asInstanceOf[ArrayType]
	        val elementType: Type = arrayType.getArrayElementType
	        if (elementType.toString == "android.content.pm.Signature") {
	          idxs += ((stmt, ref.getIndex))
	        }
	      }
	    }
在Soot中, 数组索引语句是ArrayRef类型, ref的index是一个继承于soot.Value的类型.

`lazy val analysis: LocalMustPropagationAnalysis = new LocalMustPropagationAnalysis(new BriefUnitGraph(body))`
生成LocalMustPropagationAnalysis, 该Analysis可以回答我们某一个变量在某个语句里的值是不是可以推定的常量.

    for ((stmt, value) <- idxs) {

      value match {
        case intConst: IntConstant =>
          if(intConst.value != 0)
          {
            ret += VulnResult.toConstantAPIVulnResult(stmt, body.getMethod, "fakeid reloaded vuln", "at fix addr not 0")
          }
        case idxLocal: Local =>
          val sourcevalue: Constant = analysis.getResultAtStmt(idxLocal, stmt.asInstanceOf[Stmt])
          sourcevalue match {
            case intConst: IntConstant => {
              if (intConst.value != 0) {
                ret += VulnResult.toConstantAPIVulnResult(stmt, body.getMethod, "fakeid reloaded vuln", "")
              }
            }
            case _ =>
          }
        case _ =>
      }
    }
遍历第一步获得的需要处理的队列, 分两种情况处理:

* 如果该index直接就是一个常量整数且不为0的话, 那么认为这是有漏洞的
* 如果该index是一个变量,使用analysis.getResultAtStmt回答该变量的值是不是可以推定的, 如果是的话, 检查推断值是否为0, 不为0则意味着有漏洞.

###Improvements

对于一些开发者, 他们会这么做:

	for idx in getSignatures():
	    if signatures[idx] == PREDEFINED_TRUSTED_SIG:
	        return true
	return false
这种做法也是有漏洞的.

	for idx in getSignatures():
	    if signatures[idx] != PREDEFINED_TRUSTED_SIG:
	        return false
	return true
这种做法是没有漏洞的. 
我们可以检查数组访问语句后的语句块的operator, 来区分这两种情况.

###Inter-procedural

Inter-procedural的分析基于IFDS的后向数据流框架, 需要ICFG支持, 具体代码见jade/src/java/org.k33nteam.jade/propagation/track/IFDSReachingConstantDefinitions.java. 它是基于过程内分析的,所以必须需要Soot建立完整的CallGraph, 而不能像fastanalysis一样只需要加载对应的APK即可.

####source生成

对于一个数据流分析, 为了加快分析速度, 我们并不针对所有变量实施track, 而是先确定潜在敏感API的调用语句,然后对其参数实施后向追踪. 该部分逻辑通过manager.getVulnParamAsSource实现.

	return new FlowFunction<TrackFact>() {

	                    @Override
	                    public Set<TrackFact> computeTargets(TrackFact source) {
	                        TrackFact mid = processCallToReturnFact(source);
	                        return processPotentialGeneration(stmt, mid);
	                    }

	                    private Set<TrackFact> processPotentialGeneration(Stmt stmt, TrackFact source)
	                    {
	                        if (stmt.containsInvokeExpr()) {
	                            if (DEBUG) {
	                                System.out.println("callsite: " + callSite + " of method: " + interproceduralCFG().getMethodOf(callSite));
	                            }
	                            final Value value= manager.getVulnParamAsSource(stmt);
####sink处理

数据流有始则必有终.当我们追踪的变量超出作用域, 然而仍然没有变量做接盘侠, 或者变量后向追踪到了一个常量, 那么对于该变量的追踪结束.

对于前者, 这次追踪就无功而返. 对于后者, 这意味着追踪成功, 我们可以将该常量加入变量的可能值域中.

该分析的接口通过manager.isParamVulnAndStore导出. 一旦该分析确定了某个变量事实上在数据流流动后是常量, 那么该回调会被调用.传入的参数为目前使用该变量的函数,发生调用的具体语句, 该变量推定的常量值 .

示例代码:

	getNormalFlowFunction:
	///...
	                    return new FlowFunction<TrackFact>() {
	                        @Override
	                        public Set<TrackFact> computeTargets(TrackFact source) {
	                            if(DEBUG) System.out.println("getNormalFlowFunction: " + curr + " in method: " + interproceduralCFG().getMethodOf(curr) + " next inst: " + succ + " source: "+ source);
	                            if (source != zeroValue()) {
	                                if(DEBUG) { System.out.println(source); System.out.println(assignment.getLeftOp());}
	                                if ( (assignment.getRightOp() instanceof Constant || assignment.getRightOp() instanceof StaticFieldRef) && maybeSameLocation(assignment.getLeftOp(), source.getO1())) { //notice $r0.test may not equivTo $r0.test because $r0 may be assigned at different location, use pointer analysis to avoid that
	                                    if (CONSTANT_DEBUG) {
	                                        System.out.println("constant found! killing value: " + assignment.getRightOp());
	                                    }
	                                    //we now have a constant for that value. inform callbacks.
	                                    manager.isParamVulnAndStore(interproceduralCFG().getMethodOf(source.getO2()), source.getO2(), assignment.getRightOp());
	                                    return Collections.emptySet();
	                                }
在这里, constant泛指string, int等常量, 以及一些static field, 例如https中常见的ALLOW_ALL_HOSTNAME_VERIFIER.

####二次开发建议

目前常量分析的规则已经以groovy引擎的方式实现, 一例如下所示:

	https:
	                    [
	                            "<org.apache.http.conn.ssl.SSLSocketFactory: void setHostnameVerifier(org.apache.http.conn.ssl.X509HostnameVerifier)>",
	                            0,
	                            {
	                                it == "<org.apache.http.conn.ssl.SSLSocketFactory: org.apache.http.conn.ssl.X509HostnameVerifier ALLOW_ALL_HOSTNAME_VERIFIER>"
	                            },
	                            "SSL setHostnameVerifier"
	                    ],
	cipher:
	                    [
	                            "<javax.crypto.Cipher: javax.crypto.Cipher getInstance(java.lang.String)>",
	                            0,
	                            {
	                                it ==~ /"RSA(\/\w+\/None)?"/
	                            },
	                            "RSA crypto insecure"
	                    ],
该引擎已经能够较好地表达规则描述需求. 如果有更复杂的需要实现, 可以修改org.k33nteam.jade.propagation.track,APIVulnManager.java中的代码.

该函数调用流程如下:



	main.scala 
	val vulns = if (config.fastAnalysis) acd.fastentry else acd.entry(enableDataFlowOut = config.enableFlowOut)

	org.k33nteam.jade.drivers.CheckDrivers.scala
	  def entry(enableDataFlowOut: Boolean): Iterable[VulnResult]={
	    G.reset
	    prepareMethodTraversal

	    var mid = doNaiveAPIScan ++ doAPIMethodScan ++ doCrashAnalysis ++ doManifestAnalysis
	    implicit val icfg = prepareFatCfg
	    mid = mid ++ doConstantAPIScan ++ doReachabilityAnalysis ++ doSensitiveInfoFlow
	    if(enableDataFlowOut){
	      System.gc
	      System.gc
	      mid = mid ++ doSensitiveInfoFlowOut //very slow!
	    }
	    mid
	  }

	org.k33nteam.jade.drivers/
	CheckDriver.scala
	  private def doConstantAPIScan(implicit icfg: IInfoflowCFG): Iterable[VulnResult]={
	    println("doing constant scan")
	    val manager = new APIVulnManager(constantRuleFile)
	    val problem = new IFDSReachingConstantDefinitions(new BackwardsInfoflowCFG(icfg), manager)
	    val solver = new IFDSSolver(problem)
	    solver.solve

	    //getResult from manager

	    val ret = manager.getAnalysisResult
	    println(ret)
	    ret
	  }

