# 桌面字体

应用启动时把随程序分发的字体注册到 GPUI 进程内，无需联网、修改系统字体配置或写入用户字体目录。仅终端构建不包含这些字体。

## 界面与命令

界面与代码分别设置字体和行高，参考了 [IntelliJ IDEA 的字体设置](https://www.jetbrains.com/help/idea/settings-editor-font.html)。简体中文界面优先使用本机的[等线](https://learn.microsoft.com/en-us/typography/font-list/dengxian)，程序不分发等线。没有等线时使用从 Sarasa UI SC 制作的 AltasCI UI SC 子集，包含常规和半粗两种字重。遇到子集外的汉字时继续尝试内置的完整 Sarasa Mono SC。

| 区域 | 字号 / 行高 | 字体 |
| --- | --- | --- |
| 面板标题 | 15 / 22 px | 界面无衬线字体，半粗 |
| 工作区正文与辅助说明 | 正文 14 / 21 px，辅助文字 12 / 18 px | 界面无衬线字体，启用等宽数字 |
| 控制台、命令输入、文本和模板编辑器 | 14 / 22 px | Sarasa Mono SC |
| 单行参数框 | 14 / 20 px | Sarasa Mono SC |
| 命令预览和算法标签 | 12 / 18 px | Sarasa Mono SC |

英文和半角标点占一格，汉字和全角标点占两格，制表位间隔为四格。代码区使用 7 px 或 6 px 的半角宽度，关闭连字、按字对调整间距和压缩全角标点的特性。组合重音保留在原字符上。排版不改变命令、参数或文件的内容。系统终端的对齐还受终端自身的字体和字符宽度策略影响。

## 字体来源

使用 [Sarasa Gothic 1.0.44](https://github.com/be5invis/Sarasa-Gothic/releases/tag/v1.0.44) 的简体中文 TTF 文件，遵循 [SIL Open Font License 1.1](Sarasa-LICENSE.txt)。仓库中的 `native/fonts` 包含原版 Sarasa Mono SC Regular 和经过子集化、重新命名的两份 UI 字体。运行 `altasci --license` 可查看许可与归属说明。

常规编译直接读取仓库内的字体。需要复现字体文件时，下载并解压以下两个上游压缩包至同一工作目录，可以分别放在子目录中。

| 压缩包 | SHA-256 |
| --- | --- |
| [SarasaMonoSC-TTF-1.0.44.7z](https://github.com/be5invis/Sarasa-Gothic/releases/download/v1.0.44/SarasaMonoSC-TTF-1.0.44.7z) | `202e7dc6edf6edc8b289be28784e2b92e4fcff6e77d3df5ffe780073d9abd2d7` |
| [SarasaUiSC-TTF-1.0.44.7z](https://github.com/be5invis/Sarasa-Gothic/releases/download/v1.0.44/SarasaUiSC-TTF-1.0.44.7z) | `690fcaa6f872fcde520268c307cca6c37993223fadf6c9ff128bdb74c1fc92d2` |

在安装了 `fonttools==4.69.1` 的 Python 环境里运行 `python3 scripts/prepare-fonts.py /path/to/extracted`。脚本先检查三份原始 TTF 的 SHA-256，再生成字体。UI 子集包含 GB 2312 字符、常用拉丁字母及标点和程序源码中使用的文字。

## 验证

`cargo test --locked --bin altasci desktop::typography` 用 GPUI 的排版引擎检查制表位、字形、补充平面汉字回退、组合字符和光标坐标。
