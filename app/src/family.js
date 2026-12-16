// Sumi family footer list. Hrefs/names/descs copied from the live family footer sync data
// SumiSeal entries are this site's own.
// SumiPrint is the 7th item (after SumiSeal), with the same hrefs/descriptions as the shared family list.
import { origin, home } from './words.js'

const ref = {
  'zh-TW': {
    sumiscale: ['https://sumiscale.com/zh-tw/', 'SumiScale', '動漫與插畫放大'],
    sumiseed: ['https://seed.sumiapps.com/', 'SumiSeed', '文字與檔案生成圖案'],
    sumiredact: ['https://redact.sumiapps.com/zh-tw/', 'SumiRedact', 'PDF 敏感內容遮蔽'],
    sumiframe: ['https://frame.sumiapps.com/zh-tw/', 'SumiFrame', '影片畫面擷取與篩選'],
    sumiform: ['https://form.sumiapps.com/zh-tw/', 'SumiForm', 'PDF 填表與批次套印'],
    sumiseal: [null, 'SumiSeal', '檔案本機加密封存'],
    sumiprint: ['https://print.sumiapps.com/zh-tw/', 'SumiPrint', '圖片與 PDF 送印前檢查'],
    sumiapps: 'https://sumiapps.com/zh-tw/'
  },
  'zh-CN': {
    sumiscale: ['https://sumiscale.com/zh-cn/', 'SumiScale', '动漫与插画放大'],
    sumiseed: ['https://seed.sumiapps.com/', 'SumiSeed', '文字与文件生成图案'],
    sumiredact: ['https://redact.sumiapps.com/zh-cn/', 'SumiRedact', 'PDF 敏感内容遮蔽'],
    sumiframe: ['https://frame.sumiapps.com/zh-cn/', 'SumiFrame', '视频画面截取与筛选'],
    sumiform: ['https://form.sumiapps.com/zh-cn/', 'SumiForm', 'PDF 填表与批量套打'],
    sumiseal: [null, 'SumiSeal', '文件本地加密封存'],
    sumiprint: ['https://print.sumiapps.com/zh-cn/', 'SumiPrint', '图片与 PDF 印前检查'],
    sumiapps: 'https://sumiapps.com/zh-cn/'
  },
  en: {
    sumiscale: ['https://sumiscale.com/en/', 'SumiScale', 'Anime & illustration upscaler'],
    sumiseed: ['https://seed.sumiapps.com/', 'SumiSeed', 'Art from text & files'],
    sumiredact: ['https://redact.sumiapps.com/', 'SumiRedact', 'PDF sensitive content redaction'],
    sumiframe: ['https://frame.sumiapps.com/', 'SumiFrame', 'Video frame capture & selection'],
    sumiform: ['https://form.sumiapps.com/', 'SumiForm', 'PDF form filling & batch fill'],
    sumiseal: [null, 'SumiSeal', 'Local file sealing'],
    sumiprint: ['https://print.sumiapps.com/', 'SumiPrint', 'Print file preflight check'],
    sumiapps: 'https://sumiapps.com/'
  },
  ja: {
    sumiscale: ['https://sumiscale.com/ja/', 'SumiScale', 'アニメ・イラストの拡大'],
    sumiseed: ['https://seed.sumiapps.com/', 'SumiSeed', '文字とファイルから模様を生成'],
    sumiredact: ['https://redact.sumiapps.com/ja/', 'SumiRedact', 'PDF の機密情報を墨消し'],
    sumiframe: ['https://frame.sumiapps.com/ja/', 'SumiFrame', '動画フレームの抽出と選別'],
    sumiform: ['https://form.sumiapps.com/ja/', 'SumiForm', 'PDF フォーム入力と一括差し込み'],
    sumiseal: [null, 'SumiSeal', 'ファイルを端末内で暗号化'],
    sumiprint: ['https://print.sumiapps.com/ja/', 'SumiPrint', '画像とPDFの入稿前チェック'],
    sumiapps: 'https://sumiapps.com/ja/'
  },
  ko: {
    sumiscale: ['https://sumiscale.com/ko/', 'SumiScale', '애니메이션·일러스트 확대'],
    sumiseed: ['https://seed.sumiapps.com/', 'SumiSeed', '텍스트·파일로 그림 생성'],
    sumiredact: ['https://redact.sumiapps.com/ko/', 'SumiRedact', 'PDF 민감 정보 가림 처리'],
    sumiframe: ['https://frame.sumiapps.com/ko/', 'SumiFrame', '영상 프레임 추출 및 선별'],
    sumiform: ['https://form.sumiapps.com/ko/', 'SumiForm', 'PDF 양식 작성 및 일괄 생성'],
    sumiseal: [null, 'SumiSeal', '기기에서 파일 암호화'],
    sumiprint: ['https://print.sumiapps.com/ko/', 'SumiPrint', '이미지와 PDF 인쇄 전 점검'],
    sumiapps: 'https://sumiapps.com/ko/'
  }
}

export const familyOrder = ['sumiscale', 'sumiseed', 'sumiredact', 'sumiframe', 'sumiform', 'sumiseal', 'sumiprint']

// Returns {items:[{id,href,name,desc,current}], all:href} for one BCP47 language.
export function family(lang) {
  const r = ref[lang]
  return {
    all: r.sumiapps,
    items: familyOrder.map(id => {
      const [href, name, desc] = r[id]
      return { id, href: href ?? origin + home(lang), name, desc, current: id === 'sumiseal' }
    })
  }
}
