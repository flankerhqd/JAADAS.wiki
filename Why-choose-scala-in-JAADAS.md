Scala和Java都是基于JVM的,两者完全可以无缝调用, 也就是说scala里可以直接调用java代码, 同理java也可以调用scala的(但从java调scala没有前者方便,因为scala为了支持很多的语法糖事实上大量使用了内部类机制, 很容易掉坑里, 我在开发jaadas的时候也尽量避免了从java到scala的调用) 
如果两者可以无缝调用的话,那么其实选择就广泛了. 选择scala的主要原因还是我不能忍受java本身的罗索程度. scala是一门近函数式编程语言, 表达能力和语法支持度都远高于java, 使用scala可以写出很优雅的代码.其实soot社区本身也有人开发过soot-scala的包装.

IntelliJ 对这种scala+java工程提供了良好的支持, 我之前就是在IntelliJ上开发的jaadas, 代码补全, unittest应有尽有.

以 
`jade/src/main/scala/org/k33nteam/jade/propagation/methodplugins/CheckZipEntry.scala`为例:

`IAPICheckPlugin`是过程内检测的一个基类, 想实现自己的过程内检测逻辑的话,继承与`IAPICheckPlugin`, 重载`getResult, getDesc`函数.

在getResult函数里, scala语言的威力就体现出来了. 我们这里主要的逻辑是

* 获得目前加载的APK的所有类
* 去除android.support这种google support class, 不在检测范围内的
* 读取class的method body, 获取中间码
* 检测函数中间码是否包含ZipEntry, 如果有,认为出现了ZipEntry

`object CheckZipEntry extends IAPICheckPlugin{`
  `final val SCORE = 1f;`
  `override def getResult(scene: Scene): Iterable[VulnResult] = {`
    `scene.getApplicationClasses().filter(!_.getPackageName.contains("android.support"))`
      `.map(_.getMethods.filter(_.hasActiveBody)`
      `.filter(sm => checkZipEntry(sm.getActiveBody))`
      `.map(VulnResult.toMethodAPIVulnResult(_, getDesc, "ZipEntry usage", score = SCORE)))`
      `.flatten`
  `}`

  `def checkZipEntry(body: Body): Boolean = {`
    `body.getLocals.exists(_.getType.toString == "java.util.zip.ZipEntry") || body.getParameterLocals.exists(_.getType.toString == "java.util.zip.ZipEntry")`
  `}`

  `override def getDesc: String = "Scan for ZipEntry vulnerable to unzip directory traversal vulnerability"`
`}`
在jaadas中可以看到, scala部分代码调用soot部分代码跟java调用完全没有区别, 只不过我们在java里调用代码都加括号, 而scala里如果没有参数的话括号可以略去, 所以看起来有点诡异, 比如下面代码里的_.getMethods其实对应着iterator.getMethods(), 翻译成java代码是


bool checkZipEntry(Body body)
{
    for(Local l: body.getLocals())
    {
        if(l.getType().toString() == "java.util.zip.ZipEntry") //检查函数体中是否出现了类别是java.util.zip.ZipEntry的中间变量
        {
            return true;
        }
    }
    for(Local l: body.getParameterLocals())
    {
        if(l.getType().toString() == "java.util.zip.ZipEntry")//检查函数参数是否类别为java.util.zip.ZipEntry
        {
            return true;
        }
    }
    return false;
}


@Override
List<VulnResult> getResult(Scene scene){
    List<VulnResult> list = new ArrayList<>();
    for(SootClass clz : scene.getApplicationClasses()) //获得所有类
    {
        if(!clz.getPackageName().contains("android.support"))//去除android.support
        {
            if(clz.hasActiveBody())
            {
                for(SootMethod sm: clz.getActiveBody().getMethods())//获取类的参数
                {
                    if(checkZipEntry(sm.getActiveBody()))//检查zipentry是否出现
                    {
                        list.add(VulnResult.toMethodAPIVulnResult(sm, getDesc(), "ZipEntry usage", score));
                    }
                }
            }

        }
    }
    return list;
}


这个检测逻辑本身还比较简陋, 会存在误报, 例如该函数如果自己检查了../../这种情况. 但是我们加上也不复杂.

但以这个例子, 可以看到scala的代码相对于java是非常简练的, 让人开发时有洋洋洒洒, 神采飞扬之感. 而java则给人臃肿, 老态之感.

目前来讲, 两种语言的分布是基于如下决策:

1. 如果我们在改进FlowDroid部分的代码, 例如我前面提到的BackwardConstantPropagation, 为了避免兼容性问题, 这部分以纯Java实现.
2. 如果我们在利用Soot和FlowDroid的API, 来开发具体漏洞的检测逻辑, 那么使用scala.
3. 如果存在soot和flowdroid的代码需要回调我们代码的情况, 使用java实现.
不使用scala完全是可以的, 可以选择使用纯Java实现. 但是why bother?

